/**
 * What the page of a new browser reads and shows (Story 9.7): the code that root was given at the server, and the
 * number of the key this browser made. `vilicus-proto` (`pairing.rs`) makes the number too, and both are tested with
 * its vectors.
 */
import { type Base64Url, pairing } from "./api/client-api.generated.ts";
import { bytesFromBase64Url } from "./api/values.ts";
import { numberBytes } from "./signed.ts";

/** Digits between two spaces of a number. */
const GROUP = 4;

/** The digits of the code that `typed` is, or `null`. Nothing else is sent: it may be a passphrase. */
export function codeDigits(typed: string): string | null {
  const digits = typed.replaceAll(/[ -]/g, "");
  return digits.length === pairing.codeLength && /^[0-9]+$/.test(digits) ? digits : null;
}

/** What is sent of a code with these `digits`. The rest stays here, and whoever holds up what is sent does not know it. */
export function sentDigits(digits: string): string {
  return digits.slice(0, pairing.sentLength);
}

/** The number of the public key `key` in the pairing whose code has these `digits`. */
export async function numberOf(digits: string, key: Base64Url): Promise<string> {
  const code = new TextEncoder().encode(digits);
  const under = await crypto.subtle.importKey("raw", code, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", under, numberBytes(bytesFromBase64Url(key)));
  const number = new DataView(mac).getBigUint64(0) % 10n ** BigInt(pairing.numberLength);
  const all = number.toString().padStart(pairing.numberLength, "0");
  const groups = Array.from({ length: pairing.numberLength / GROUP }, (_, at) => all.slice(at * GROUP, (at + 1) * GROUP));
  return groups.join(" ");
}
