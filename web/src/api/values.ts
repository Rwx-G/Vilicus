/**
 * The forms of the client API that JavaScript has another type for. Each function refuses what the Core refuses:
 * `web/test/` and `vilicus-proto` test both with the same vectors.
 */
import type { Base64Url, Uint64 } from "./client-api.generated.ts";

const UINT64_END = 2n ** 64n;
const ALPHABET = { alphabet: "base64url" } as const;

export function uint64FromBigInt(value: bigint): Uint64 {
  if (value < 0n || value >= UINT64_END) {
    throw new RangeError("not an integer from 0 to 2^64 - 1");
  }
  return value.toString();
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
  return bytes.toBase64({ ...ALPHABET, omitPadding: true });
}

export function bytesFromBase64Url(text: Base64Url): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.fromBase64(text, ALPHABET);
  // The decoder of the browser also takes padding, spaces and bits left over.
  if (base64UrlFromBytes(bytes) !== text) {
    throw new RangeError("not base64url without padding");
  }
  return bytes;
}
