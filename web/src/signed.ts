/**
 * What the device of a member signs (AD-21, D184): the bytes that vilicus-proto makes of the same parts. Both are
 * tested with its vectors.
 */
import { type Id, pairing, signing } from "./api/client-api.generated.ts";

const encoder = new TextEncoder();

/** The bytes of all of `parts`. */
function joined(...parts: ReadonlyArray<Uint8Array>): Uint8Array<ArrayBuffer> {
  let size = 0;
  for (const part of parts) {
    size += part.length;
  }
  const all = new Uint8Array(size);
  let end = 0;
  for (const part of parts) {
    all.set(part, end);
    end += part.length;
  }
  return all;
}

/** `part` after its length. */
function sized(part: Uint8Array): Uint8Array {
  const size = new Uint8Array(4);
  new DataView(size.buffer).setUint32(0, part.length);
  return joined(size, part);
}

/** A request with this counter in the session `session`, whose body has the hash `bodyHash`. */
export function requestBytes(
  session: Uint8Array,
  counter: bigint,
  method: string,
  path: string,
  bodyHash: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const count = new Uint8Array(8);
  new DataView(count.buffer).setBigUint64(0, counter);
  return joined(
    encoder.encode(signing.requestDomain),
    session,
    count,
    sized(encoder.encode(method)),
    sized(encoder.encode(path)),
    bodyHash,
  );
}

/** That whoever sends the public key `key` holds its private half, in the pairing `context`. */
export function possessionBytes(context: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> {
  return joined(encoder.encode(signing.possessionDomain), sized(context), key);
}

/** What the number of the public key `key` is the hash of, in the pairing whose code has the digits `code`. */
export function numberBytes(code: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> {
  return joined(encoder.encode(pairing.numberDomain), sized(code), key);
}

/** That the device `device` opens a session, for this nonce of the Core. */
export function openingBytes(device: Id, nonce: Uint8Array): Uint8Array<ArrayBuffer> {
  const id = Uint8Array.fromHex(device.replaceAll("-", ""));
  return joined(encoder.encode(signing.sessionDomain), id, nonce);
}
