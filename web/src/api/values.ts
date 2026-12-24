/**
 * The forms of the client API: the only place that makes one of any other value. Each function refuses what the
 * Core refuses: `web/test/` and `vilicus-proto` test both with the same vectors.
 */
import type { Base64Url, CallId, Id, Timestamp, Uint64 } from "./client-api.generated.ts";

const UINT64_END = 2n ** 64n;
const ALPHABET = { alphabet: "base64url" } as const;

/** The id that `text` is, for one that comes from elsewhere than an answer, such as the address of a page. */
export function idFromText(text: string): Id {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(text)) {
    throw new RangeError("not a UUIDv7 in lowercase");
  }
  return text as Id;
}

/** The id of a new call. A call that is sent again keeps the id it has. */
export function newCallId(): CallId {
  return crypto.randomUUID() as string as CallId;
}

export function timestampFromDate(date: Date): Timestamp {
  const text = date.toISOString();
  // A year outside 0 to 9999 is written with a sign.
  if (!/^[0-9]{4}-/.test(text)) {
    throw new RangeError("not an instant from year 0 to 9999");
  }
  return text as Timestamp;
}

export function dateFromTimestamp(text: Timestamp): Date {
  const date = new Date(text);
  // Date also reads other forms, and days that are not.
  if (timestampFromDate(date) !== text) {
    throw new RangeError("not an instant in UTC with its milliseconds");
  }
  return date;
}

export function uint64FromBigInt(value: bigint): Uint64 {
  if (value < 0n || value >= UINT64_END) {
    throw new RangeError("not an integer from 0 to 2^64 - 1");
  }
  return value.toString() as Uint64;
}

export function bigIntFromUint64(text: Uint64): bigint {
  if (!/^(0|[1-9][0-9]{0,19})$/.test(text)) {
    throw new RangeError("not the digits of an integer");
  }
  const value = BigInt(text);
  uint64FromBigInt(value);
  return value;
}

export function base64UrlFromBytes(bytes: Uint8Array): Base64Url {
  return bytes.toBase64({ ...ALPHABET, omitPadding: true }) as Base64Url;
}

export function bytesFromBase64Url(text: Base64Url): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.fromBase64(text, ALPHABET);
  // The decoder of the browser also takes padding, spaces and bits left over.
  if (base64UrlFromBytes(bytes) !== text) {
    throw new RangeError("not base64url without padding");
  }
  return bytes;
}
