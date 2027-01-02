/**
 * This browser as a paired device (AD-21, D184; Story 7.7). It keeps the private half of a key pair that no script can
 * read, not even this one, and the counter of the requests of its session. Every tab of a browser profile shares both,
 * as they share the cookie. Whoever clears the data of the site takes them away: the browser is then paired no more.
 *
 * It keeps a key for each account that is used here, two at most: that of the administration, and that of one member
 * (D193). Whoever set the instance up is both, in one browser. Two members who share a computer have a profile each.
 */
import { type Account, type Base64Url, type DeviceNonce, type DeviceProof, type Id, signing } from "./api/client-api.generated.ts";
import { base64UrlFromBytes, bytesFromBase64Url } from "./api/values.ts";
import { openingBytes, possessionBytes, requestBytes } from "./signed.ts";

/** Which of the accounts of this browser. */
export type Owner = Account["kind"];

interface Device {
  readonly id: Id;
  readonly key: CryptoKey;
  /** Whose passkey was made with it, as an authenticator says it. */
  readonly userHandle: Base64Url;
  /** It was made for an enrollment, and nobody said yet that this ended well. */
  readonly isUnsettled?: boolean;
}

interface OwnSession {
  /** Its id, which is no secret: the cookie is, and no script reads it. */
  readonly id: Base64Url;
  /** The counter of the last request that was signed. */
  readonly counter: bigint;
  /** Whose key signs its requests. */
  readonly owner: Owner;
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
    /** Another tab went on in another session, for which this is not good. */
    | "other_session"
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
  /** Keeps the session `id` of `owner`, which took the place of the one before. */
  readonly open: (id: Base64Url, owner: Owner) => Promise<void>;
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

/** Where the key of each account is. */
const DEVICES = { administrator: "device_administrator", member: "device_member" } as const satisfies Record<Owner, string>;

/**
 * Where the key is of a member who comes back (Story 9.12), until the Core has it. What signs a member in here stays good
 * until then. The page may be loaded anew meanwhile, as they read their test in another app.
 */
const COMING_BACK = "device_coming_back";

const kept = {
  comingBack: (): Promise<Device | undefined> => inStore("readonly", (store) => store.get(COMING_BACK)),
  keepComingBack: (device: Device) => inStore("readwrite", (store) => store.put(device, COMING_BACK)),
  forgetComingBack: () => inStore("readwrite", (store) => store.delete(COMING_BACK)),
  /** Has it take the place of the one there was for a member, if there is one. Both are written, or neither. */
  settleComingBack: () =>
    inStore<Device | undefined>("readwrite", (store) => {
      const reading = store.get(COMING_BACK);
      reading.addEventListener("success", () => {
        const device: Device | undefined = reading.result;
        if (device !== undefined) {
          store.put(device, DEVICES.member);
          store.delete(COMING_BACK);
        }
      });
      return reading;
    }),
  device: (owner: Owner): Promise<Device | undefined> => inStore("readonly", (store) => store.get(DEVICES[owner])),
  session: (): Promise<OwnSession | undefined> => inStore("readonly", (store) => store.get("session")),
  keepDevice: (owner: Owner, device: Device) => inStore("readwrite", (store) => store.put(device, DEVICES[owner])),
  forgetDevice: (owner: Owner) => inStore("readwrite", (store) => store.delete(DEVICES[owner])),
  keepSession: (session: OwnSession) => inStore("readwrite", (store) => store.put(session, "session")),
  forgetSession: () => inStore("readwrite", (store) => store.delete("session")),
  /** The session with its next counter, which nobody else is given: {@link atOnce} waits for no turn. */
  countUp: async (): Promise<OwnSession | undefined> => {
    const next = (session: OwnSession): OwnSession => ({ ...session, counter: session.counter + 1n });
    const before = await inStore<OwnSession | undefined>("readwrite", (store) => {
      const reading = store.get("session");
      reading.addEventListener("success", () => {
        const session: OwnSession | undefined = reading.result;
        if (session !== undefined) {
          store.put(next(session), "session");
        }
      });
      return reading;
    });
    return before === undefined ? undefined : next(before);
  },
  /** Gives the session its id `id`, unless it has it already: its counter began again when it was given. */
  renewSession: (id: Base64Url) =>
    inStore<OwnSession>("readwrite", (store) => {
      const reading = store.get("session");
      reading.addEventListener("success", () => {
        const session: OwnSession = reading.result;
        if (session.id !== id) {
          store.put({ id, counter: 0n, owner: session.owner } satisfies OwnSession, "session");
        }
      });
      return reading;
    }),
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
    // Kept first: a counter that was sent and is not kept would be sent twice.
    const session = await kept.countUp();
    if (session === undefined) {
      const devices = [await kept.device("member"), await kept.device("administrator")];
      return { kind: "unsigned", why: devices.some((device) => device !== undefined) ? "no_session" : "not_paired" };
    }
    const device = await kept.device(session.owner);
    if (device === undefined) {
      return { kind: "unsigned", why: "not_paired" };
    }
    const { counter } = session;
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

const turn: Turn = {
  sign,
  renew: async (id) => {
    await kept.renewSession(id);
  },
  open: async (id, owner) => {
    await kept.keepSession({ id, counter: 0n, owner });
  },
};

/**
 * Has `act` send requests of the session, one after the other, while no other tab sends any. It ends when the head of
 * the last answer is there, by which the Core has counted that request, and not with the body, which may be long.
 */
export function inTurn<Result>(act: (turn: Turn) => Promise<Result>): Promise<Unsigned | Result> {
  return alone(() => act(turn));
}

/**
 * The same at once, whatever another tab or this one sends: for what cannot wait. Each request has a counter of its own,
 * and two that are under way may arrive the other way round. The Core then refuses the one that came too late, as it
 * does one that was sent twice, and did nothing of it.
 */
export function atOnce<Result>(act: (turn: Turn) => Promise<Result>): Promise<Result> {
  return act(turn);
}

/** What this browser is of an account: its id as a device, and whose passkey goes with it. */
export type OwnDevice = Pick<Device, "id" | "userHandle" | "isUnsettled">;

/** That for each account it has a key for. */
export interface OwnDevices {
  readonly administrator?: OwnDevice;
  readonly member?: OwnDevice;
}

/** The accounts this browser is a device of, or why it keeps nothing. */
export async function ownDevices(): Promise<
  Unsigned | { readonly kind: "read"; readonly devices: OwnDevices }
> {
  try {
    const [administrator, member] = [await kept.device("administrator"), await kept.device("member")];
    return { kind: "read", devices: { ...(administrator && { administrator }), ...(member && { member }) } };
  } catch (error) {
    return unkept(error);
  }
}

/**
 * Whether this browser has the key of a member: of one who is `enrolled`, or of whom it is not known here, or why it cannot
 * say.
 */
export async function memberHere(): Promise<Unsigned | { readonly kind: "none" | "unsettled" | "enrolled" }> {
  const own = await ownDevices();
  if (own.kind === "unsigned") {
    return own;
  }
  const { member } = own.devices;
  return { kind: member === undefined ? "none" : member.isUnsettled ? "unsettled" : "enrolled" };
}

/** The session this browser has, as far as it knows. */
export async function ownSession(): Promise<Pick<OwnSession, "id" | "owner"> | null> {
  try {
    return (await kept.session()) ?? null;
  } catch {
    return null;
  }
}

/** The member of this browser is enrolled: their key is good. */
export async function memberIsEnrolled(): Promise<void> {
  try {
    await alone(async () => {
      const device = await kept.device("member");
      if (device?.isUnsettled) {
        await kept.keepDevice("member", { ...device, isUnsettled: false });
      }
    });
  } catch {
    // The administration is offered first until it is.
  }
}

/**
 * Forgets the key of a member who was not enrolled in the end, and no other: the Core said in the session of the
 * administrator that there is no member. Another tab may have gone on to enroll one since, whose session is the one
 * there is then. A login that is refused since nobody has the key forgets none: whoever has it may be stored a moment
 * later, or be in the files of a backup, and to pair the browser again takes somebody at the server.
 */
export async function forgetMember(): Promise<void> {
  try {
    await alone(async () => {
      const [session, member] = [await kept.session(), await kept.device("member")];
      if (session?.owner === "administrator" && member?.isUnsettled) {
        await kept.forgetDevice("member");
      }
    });
  } catch {
    // It opens nothing either way.
  }
}

/**
 * The Core removed the device `id`, which this browser was for its member: neither its key nor its session is good any
 * more. Another tab may have paired the browser anew since, and the administration keeps what it has.
 */
export async function forgetRemoved(id: Id): Promise<void> {
  try {
    await alone(async () => {
      const [session, member] = [await kept.session(), await kept.device("member")];
      if (member?.id !== id) {
        return;
      }
      if (session?.owner === "member") {
        await kept.forgetSession();
      }
      await kept.forgetDevice("member");
    });
  } catch {
    // It opens nothing either way.
  }
}

/** Whether this browser has the key of a member who comes back, which the Core took and did not store yet. */
export async function hasComingBack(): Promise<boolean> {
  try {
    return (await kept.comingBack()) !== undefined;
  } catch {
    return false;
  }
}

/** Forgets that key. Throws when it stays: the Core may not be told of another one then. */
export async function forgetComingBack(): Promise<void> {
  await kept.forgetComingBack();
}

/**
 * The Core stored that key: it is the one of the member here now, if it is not already. Whether this browser has the key of
 * a member then.
 */
export async function settleComingBack(): Promise<boolean> {
  try {
    await kept.settleComingBack();
    return (await kept.device("member")) !== undefined;
  } catch {
    return false;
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

/** Signs that this device opens a session of `owner`. Throws when it is paired no more. */
export async function proofFor(owner: Owner, { token, nonce }: DeviceNonce): Promise<DeviceProof> {
  const { id, key } = (await kept.device(owner)) as Device;
  return { device: id, token, signature: await signatureOf(key, openingBytes(id, bytesFromBase64Url(nonce))) };
}

/**
 * Runs `login` and keeps the session of `owner` whose id `idOf` finds in what came of it. No tab sends a request between the
 * moment the cookie changes and the moment its id is kept.
 */
export function openSession<Result>(
  login: () => Promise<Result>,
  idOf: (result: Result) => Base64Url | null,
  owner: Owner,
): Promise<Unsigned | Result> {
  return alone(async () => {
    const result = await login();
    const id = idOf(result);
    if (id !== null) {
      await kept.keepSession({ id, counter: 0n, owner });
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
  /** Keeps it as that of `owner`, with the id the Core gave it, and whose passkey goes with it. */
  readonly keep: (owner: Owner, device: OwnDevice) => Promise<void>;
  /** Keeps it as that of a member who comes back, beside the one there is ({@link settleComingBack}). */
  readonly keepComingBack: (device: OwnDevice) => Promise<void>;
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
    keep: async (owner, device) => {
      await kept.keepDevice(owner, { ...device, key: privateKey });
      // A browser may refuse, and then it may take the key away when it runs short of space. Firefox asks the member,
      // who may never answer, so nothing waits for it.
      void navigator.storage.persist();
    },
    keepComingBack: async (device) => {
      await kept.keepComingBack({ ...device, key: privateKey });
      void navigator.storage.persist();
    },
  };
}
