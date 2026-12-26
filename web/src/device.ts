/**
 * This browser as a paired device (AD-21, D184; Story 7.7). It keeps the private half of a key pair that no script can
 * read, not even this one, and the counter of the requests of its session. Every tab of a browser profile shares both,
 * as they share the cookie. Whoever clears the data of the site takes them away: the browser is then paired no more.
 */
import { type Base64Url, type DeviceNonce, type DeviceProof, type Id, signing } from "./api/client-api.generated.ts";
import { base64UrlFromBytes, bytesFromBase64Url } from "./api/values.ts";
import { openingBytes, possessionBytes, requestBytes } from "./signed.ts";

interface Device {
  readonly id: Id;
  readonly key: CryptoKey;
}

interface OwnSession {
  /** Its id, which is no secret: the cookie is, and no script reads it. */
  readonly id: Base64Url;
  /** The counter of the last request that was signed. */
  readonly counter: bigint;
}

/** The name of a header, and what it says. */
export type Header = [name: string, value: string];

/** Why there is nothing to send. */
export interface Unsigned {
  readonly kind: "unsigned";
  readonly why:
    /** The browser has no key: it was never paired, its data was cleared, or it is a private window. */
    | "not_paired"
    /** Nobody signed in here. */
    | "no_session"
    /** The browser keeps nothing for this site. */
    | "no_storage"
    /** The turn of this tab did not come in time, or the browser did not read what it keeps. */
    | "busy"
    /** The browser cannot have its tabs take turns. */
    | "too_old";
}

/** What a tab does while no other sends anything. */
export interface Turn {
  /** The headers that sign the next request, or why there are none. */
  readonly sign: (method: string, path: string, body: string) => Promise<Unsigned | Signed>;
  /** Keeps the id that the session has now. The counter begins again. */
  readonly renew: (id: Base64Url) => Promise<void>;
}

interface Signed {
  readonly kind: "signed";
  readonly signature: ReadonlyArray<Header>;
}

const STORE = "kept";
/** How long a tab waits for its turn. `[ASSUMPTION]`: another may wait for a slow answer, or be frozen. */
const TURN_MS = 20_000;
/** How long the browser may take to read or write what it keeps, while the other tabs wait. `[ASSUMPTION]` */
const STORE_MS = 10_000;
const ALGORITHM = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;

/** What a wait that took too long is refused with. */
const LATE = "TimeoutError";

function opened(late: AbortSignal): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("vilicus", 1);
    late.addEventListener("abort", () => {
      reject(late.reason);
    });
    opening.addEventListener("upgradeneeded", () => {
      opening.result.createObjectStore(STORE);
    });
    opening.addEventListener("success", () => {
      if (late.aborted) {
        opening.result.close();
      }
      resolve(opening.result);
    });
    opening.addEventListener("error", () => {
      reject(opening.error);
    });
  });
}

/** The result of `act`, once what it wrote is kept. What comes too late is not written: another tab may have its turn. */
async function inStore<Result>(
  mode: IDBTransactionMode,
  act: (store: IDBObjectStore) => IDBRequest<Result>,
): Promise<Result> {
  const late = AbortSignal.timeout(STORE_MS);
  const database = await opened(late);
  try {
    return await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE, mode);
      let isOver = false;
      const asked = act(transaction.objectStore(STORE));
      transaction.addEventListener("complete", () => {
        isOver = true;
        resolve(asked.result);
      });
      transaction.addEventListener("abort", () => {
        isOver = true;
        reject(transaction.error);
      });
      late.addEventListener("abort", () => {
        if (!isOver) {
          reject(late.reason);
          transaction.abort();
        }
      });
    });
  } finally {
    database.close();
  }
}

/** Why what the browser keeps was not read or written. */
const unkept = (error: unknown): Unsigned => ({
  kind: "unsigned",
  why: error instanceof DOMException && error.name === LATE ? "busy" : "no_storage",
});

const kept = {
  device: (): Promise<Device | undefined> => inStore("readonly", (store) => store.get("device")),
  session: (): Promise<OwnSession | undefined> => inStore("readonly", (store) => store.get("session")),
  keepDevice: (device: Device) => inStore("readwrite", (store) => store.put(device, "device")),
  keepSession: (session: OwnSession) => inStore("readwrite", (store) => store.put(session, "session")),
};

const digestOf = async (bytes: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

async function signatureOf(key: CryptoKey, bytes: Uint8Array<ArrayBuffer>): Promise<Base64Url> {
  return base64UrlFromBytes(new Uint8Array(await crypto.subtle.sign(ALGORITHM, key, bytes)));
}

/**
 * Runs `act` while no other tab of this browser does the same. The Core takes the requests of a session in the order
 * of their counters, and two that are sent at once may arrive the other way round.
 */
async function alone<Result>(act: () => Promise<Result>): Promise<Unsigned | Result> {
  if (navigator.locks === undefined) {
    return { kind: "unsigned", why: "too_old" };
  }
  let hasBegun = false;
  try {
    return await navigator.locks.request("vilicus-session", { signal: AbortSignal.timeout(TURN_MS) }, () => {
      hasBegun = true;
      return act();
    });
  } catch (error) {
    if (hasBegun) {
      throw error;
    }
    return { kind: "unsigned", why: "busy" };
  }
}

async function sign(method: string, path: string, body: string): Promise<Unsigned | Signed> {
  try {
    const [device, session] = [await kept.device(), await kept.session()];
    if (device === undefined || session === undefined) {
      return { kind: "unsigned", why: device === undefined ? "not_paired" : "no_session" };
    }
    const counter = session.counter + 1n;
    // Kept first: a counter that was sent and is not kept would be sent twice.
    await kept.keepSession({ ...session, counter });
    const bodyHash = await digestOf(new TextEncoder().encode(body));
    const bytes = requestBytes(bytesFromBase64Url(session.id), counter, method, path, bodyHash);
    return {
      kind: "signed",
      signature: [
        [signing.counterHeader, counter.toString()],
        [signing.signatureHeader, await signatureOf(device.key, bytes)],
      ],
    };
  } catch (error) {
    return unkept(error);
  }
}

/**
 * Has `act` send requests of the session, one after the other, while no other tab sends any. It ends when the head of
 * the last answer is there, by which the Core has counted that request, and not with the body, which may be long.
 */
export function inTurn<Result>(act: (turn: Turn) => Promise<Result>): Promise<Unsigned | Result> {
  const renew = async (id: Base64Url) => {
    await kept.keepSession({ id, counter: 0n });
  };
  return alone(() => act({ sign, renew }));
}

/** The id of this device, or why it can open no session. */
export async function ownDevice(): Promise<Unsigned | { readonly kind: "paired"; readonly id: Id }> {
  try {
    const device = await kept.device();
    return device === undefined ? { kind: "unsigned", why: "not_paired" } : { kind: "paired", id: device.id };
  } catch (error) {
    return unkept(error);
  }
}

/** Why this browser could keep no key, or `null`. It is tried, since some say so only when something is written. */
export async function keepsAnything(): Promise<Unsigned | null> {
  try {
    await inStore("readwrite", (store) => store.put(true, "tried"));
    return navigator.locks === undefined ? { kind: "unsigned", why: "too_old" } : null;
  } catch (error) {
    return unkept(error);
  }
}

/** Signs that this device opens a session. Throws when it is paired no more. */
export async function proofFor({ token, nonce }: DeviceNonce): Promise<DeviceProof> {
  const { id, key } = (await kept.device()) as Device;
  return { device: id, token, signature: await signatureOf(key, openingBytes(id, bytesFromBase64Url(nonce))) };
}

/**
 * Runs `login` and keeps the session whose id `idOf` finds in what came of it. No tab sends a request between the
 * moment the cookie changes and the moment its id is kept.
 */
export function openSession<Result>(
  login: () => Promise<Result>,
  idOf: (result: Result) => Base64Url | null,
): Promise<Unsigned | Result> {
  return alone(async () => {
    const result = await login();
    const id = idOf(result);
    if (id !== null) {
      await kept.keepSession({ id, counter: 0n });
    }
    return result;
  });
}

/** A key pair that is made and not paired yet. */
export interface NewDevice {
  /** The public key, as the Core reads it. */
  readonly key: Base64Url;
  /** That this browser holds the private one. */
  readonly proof: Base64Url;
  /** Keeps it with the id the Core gave it. */
  readonly keep: (id: Id) => Promise<void>;
}

/**
 * Makes the key pair of this browser for the pairing `context`.
 */
export async function newDevice(context: Uint8Array): Promise<NewDevice> {
  // The private half cannot be taken out, whoever asks. The public one always can.
  const { publicKey, privateKey } = await crypto.subtle.generateKey(ALGORITHM, false, ["sign", "verify"]);
  const key = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  return {
    key: base64UrlFromBytes(key),
    proof: await signatureOf(privateKey, possessionBytes(context, key)),
    keep: async (id) => {
      await kept.keepDevice({ id, key: privateKey });
      // A browser may refuse, and then it may take the key away when it runs short of space. Firefox asks the member,
      // who may never answer, so nothing waits for it.
      void navigator.storage.persist();
    },
  };
}
