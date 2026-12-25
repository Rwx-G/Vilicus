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
    | "no_storage";
}

const STORE = "kept";
const ALGORITHM = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;

function opened(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("vilicus", 1);
    opening.addEventListener("upgradeneeded", () => {
      opening.result.createObjectStore(STORE);
    });
    opening.addEventListener("success", () => {
      resolve(opening.result);
    });
    opening.addEventListener("error", () => {
      reject(opening.error);
    });
  });
}

/** The result of `act`, once what it wrote is kept. */
async function inStore<Result>(
  mode: IDBTransactionMode,
  act: (store: IDBObjectStore) => IDBRequest<Result>,
): Promise<Result> {
  const database = await opened();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE, mode);
      const asked = act(transaction.objectStore(STORE));
      transaction.addEventListener("complete", () => {
        resolve(asked.result);
      });
      transaction.addEventListener("abort", () => {
        reject(transaction.error);
      });
    });
  } finally {
    database.close();
  }
}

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
const alone = <Result>(act: () => Promise<Result>): Promise<Result> => navigator.locks.request("vilicus-session", act);

/**
 * Has `send` send the next request of the session, with the headers that sign it. The next one waits until the head
 * of the answer is there, by which the Core has counted this one. It does not wait for the body, which may be long.
 */
export async function sendSigned(
  method: string,
  path: string,
  body: string,
  send: (signature: ReadonlyArray<Header>) => Promise<Response>,
): Promise<Unsigned | { readonly kind: "sent"; readonly response: Response }> {
  const bodyHash = await digestOf(new TextEncoder().encode(body));
  let signature: ReadonlyArray<Header>;
  const next = async () => {
    try {
      const [device, session] = [await kept.device(), await kept.session()];
      if (device === undefined || session === undefined) {
        return { kind: "unsigned", why: device === undefined ? "not_paired" : "no_session" } as const;
      }
      const counter = session.counter + 1n;
      // Kept first: a counter that was sent and is not kept would be sent twice.
      await kept.keepSession({ ...session, counter });
      const bytes = requestBytes(bytesFromBase64Url(session.id), counter, method, path, bodyHash);
      signature = [
        [signing.counterHeader, counter.toString()],
        [signing.signatureHeader, await signatureOf(device.key, bytes)],
      ];
    } catch {
      return { kind: "unsigned", why: "no_storage" } as const;
    }
    return { kind: "sent", response: await send(signature) } as const;
  };
  return alone(next);
}

/** The id of this device, or why it can open no session. */
export async function ownDevice(): Promise<Unsigned | { readonly kind: "paired"; readonly id: Id }> {
  try {
    const device = await kept.device();
    return device === undefined ? { kind: "unsigned", why: "not_paired" } : { kind: "paired", id: device.id };
  } catch {
    return { kind: "unsigned", why: "no_storage" };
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
): Promise<Result> {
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
  /** Keeps it, once the Core has given it an id. */
  readonly keep: (id: Id) => Promise<void>;
}

/**
 * Makes the key pair of this browser for the pairing `context`. No page of this version pairs one: those of
 * Stories 8.4, 9.1 and 9.7 do.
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
