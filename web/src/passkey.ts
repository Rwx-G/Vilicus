/**
 * What the client asks of a passkey (FR-10; Story 7.6). The browser shows its own dialog and signs; whether what it
 * gives is good is decided by the Core alone.
 */
import {
  type CheckNumber,
  type Id,
  type LoginChallenge,
  type NewAdministrator,
  type NewPasskey,
  type PasskeyAssertion,
  type RecoveryStep,
  routes,
  type SessionState,
  type SetupEnd,
  type StepUpPrompt,
  type StepUpResult,
} from "./api/client-api.generated.ts";
import {
  change,
  isCheckNumber,
  isDeviceNonce,
  isLoggedIn,
  isLoginChallenge,
  isNewPasskey,
  isRecoveryStep,
  isSessionState,
  isSetupEnd,
  isStepUpResult,
  type Outcome,
  read,
  type ReadingRoute,
} from "./api/request.ts";
import { base64UrlFromBytes, bytesFromBase64Url, newCallId } from "./api/values.ts";
import { keepsAnything, type NewDevice, newDevice, openSession, ownDevice, proofFor } from "./device.ts";

/** Why there is nothing to send. */
export type NoAssertion =
  /** The member said no or waited too long, or this device has no passkey for the instance: a page cannot tell. */
  | { readonly kind: "not_given" }
  /** The page is not at the name of the instance, for which every passkey is. */
  | { readonly kind: "other_address" }
  /** The browser knows no passkeys. */
  | { readonly kind: "no_passkeys" };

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
    const text = (bytes: ArrayBuffer) => base64UrlFromBytes(new Uint8Array(bytes));
    return {
      kind: "given",
      assertion: {
        credential_id: text(credential.rawId),
        client_data: text(clientDataJSON),
        authenticator_data: text(authenticatorData),
        signature: text(signature),
        user_handle: text(userHandle),
      },
    };
  } catch (error) {
    const isOfAddress = error instanceof DOMException && error.name === "SecurityError";
    return { kind: isOfAddress ? "other_address" : "not_given" };
  }
}

/**
 * Logs a member in with the passkey they choose, on this device, which the session belongs to from then on. The
 * session is in a cookie that no script sees.
 */
export async function signIn(): Promise<Outcome<SessionState> | NoAssertion> {
  const device = await ownDevice();
  if (device.kind === "unsigned") {
    return device;
  }
  const begun = await read(routes.loginChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  // After the passkey: what the device signs is good for a minute, and a member may take longer.
  const nonce = await read(routes.deviceNonce, isDeviceNonce, device.id);
  if (nonce.kind !== "answered") {
    return nonce;
  }
  const { token } = begun.answer;
  try {
    const login = { token, assertion: given.assertion, device: await proofFor(nonce.answer) };
    const opened = await openSession(
      () => change(routes.login, login, isLoggedIn),
      (outcome) => (outcome.kind === "answered" ? outcome.answer.session : null),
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
  if ((await ownDevice()).kind === "paired") {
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

/** What the browser made for `asked`: a passkey that says whose it is, whose owner is verified each time. */
async function created(asked: NewPasskey): Promise<AuthenticatorAttestationResponse | NoAssertion> {
  try {
    const credential = await navigator.credentials.create({
      publicKey: {
        challenge: bytesFromBase64Url(asked.challenge),
        rp: { id: asked.rp_id, name: "Vilicus" },
        user: {
          id: bytesFromBase64Url(asked.user_handle),
          name: `Vilicus (${asked.rp_id})`,
          displayName: `Vilicus (${asked.rp_id})`,
        },
        pubKeyCredParams: asked.algorithms.map(({ kind }) => ({ type: "public-key", alg: algorithms[kind] })),
        timeout: asked.timeout_seconds * 1000,
        attestation: "none",
        authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      },
    });
    const isPasskey =
      credential instanceof PublicKeyCredential && credential.response instanceof AuthenticatorAttestationResponse;
    return isPasskey ? (credential.response as AuthenticatorAttestationResponse) : { kind: "not_given" };
  } catch (error) {
    return { kind: error instanceof DOMException && error.name === "SecurityError" ? "other_address" : "not_given" };
  }
}

/** A passkey and the key of this browser, which the Core has not stored yet. */
export interface Made {
  readonly kind: "made";
  readonly administrator: NewAdministrator;
  readonly device: NewDevice;
  /** The id the Core gives this browser. */
  readonly id: Id;
}

/** Makes what `route` asks an administrator for. */
async function made(route: ReadingRoute): Promise<Exclude<Outcome<never>, { kind: "answered" }> | NoAssertion | Made> {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  // Before a passkey is made that this browser could not sign in with.
  const refused = await keepsAnything();
  if (refused !== null) {
    return refused;
  }
  const begun = await read(route, isNewPasskey);
  if (begun.kind !== "answered") {
    return begun;
  }
  const { registration, device: id } = begun.answer;
  const passkey = await created(begun.answer);
  if ("kind" in passkey) {
    return passkey;
  }
  const device = await newDevice(bytesFromBase64Url(registration));
  const text = (bytes: ArrayBuffer) => base64UrlFromBytes(new Uint8Array(bytes));
  const administrator = {
    registration,
    client_data: text(passkey.clientDataJSON),
    attestation_object: text(passkey.attestationObject),
    device_key: device.key,
    device_proof: device.proof,
  };
  return { kind: "made", administrator, device, id };
}

/**
 * Makes the passkey of the first administrator and the key of this browser, which the Core stores together. The browser
 * keeps its key before it sends anything: when the answer is lost it can sign in, if both were stored.
 */
export async function makeAdministrator(): Promise<Outcome<SetupEnd> | NoAssertion> {
  const first = await made(routes.beginAdministrator);
  if (first.kind !== "made") {
    return first;
  }
  try {
    await first.device.keep(first.id);
  } catch {
    return { kind: "unsigned", why: "no_storage" };
  }
  return change(routes.makeAdministrator, first.administrator, isSetupEnd);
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
 * The same for an administrator who comes back (Story 8.5). This browser may have a key already, of the administrator
 * they were or of a member, and it is good until the new one is stored: so the new one takes its place only when the Core
 * said that it is. When the answer is lost the same passkey is sent again, which stores nothing twice: the Core says
 * that it is stored, or stores it now. `before` is the passkey of a try that did not learn it.
 */
export async function comeBack(before: Made | null): Promise<Outcome<RecoveryStep> | NoAssertion | Unsettled> {
  const next = before ?? (await made(routes.beginRecovery));
  if (next.kind !== "made") {
    return next;
  }
  const send = () => change(routes.recover, next.administrator, isRecoveryStep);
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
  if (stored.kind === "answered") {
    try {
      await next.device.keep(next.id);
    } catch {
      return { kind: "unsigned", why: "no_storage" };
    }
  }
  return stored;
}

/** Has the member of the session show with their passkey that it is still them: the session goes on. */
export async function proveSession(): Promise<Outcome<SessionState> | NoAssertion> {
  const begun = await read(routes.proofChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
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
): Promise<Outcome<StepUpResult> | NoAssertion | null> {
  const hash = await crypto.subtle.digest("SHA-256", bytesFromBase64Url(asked.request));
  const given = await assertionFor(asked, { signal });
  if (signal.aborted) {
    return null;
  }
  if (given.kind !== "given") {
    return given;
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
