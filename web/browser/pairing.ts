/**
 * What the browser tests do with the client's own device module (src/device.ts), in the page and beside the client: no
 * page of the product pairs a browser yet. Bytes are in hexadecimal, as for the Core of the testbed.
 */
import type { Base64Url, Id } from "../src/api/client-api.generated.ts";
import { type Header, type NewDevice, newDevice, openSession, sendSigned } from "../src/device.ts";

const hexOf = (text: string) => Uint8Array.fromBase64(text, { alphabet: "base64url" }).toHex();

let made: NewDevice;

const tools = {
  async make(context: string): Promise<{ key: string; proof: string }> {
    made = await newDevice(Uint8Array.fromHex(context));
    return { key: hexOf(made.key), proof: hexOf(made.proof) };
  },
  keep: (id: Id): Promise<void> => made.keep(id),
  /** Keeps the session `id`, as after a login. */
  open: (id: Base64Url): Promise<Base64Url> => openSession(async () => id, (own) => own),
  /** Reads `path` as the client does. */
  async read(path: string): Promise<{ status: number; body: unknown }> {
    const sent = await sendSigned("GET", path, "", (headers) => fetch(path, { headers: [...headers] }));
    if (sent.kind === "unsigned") {
      throw new Error(sent.why);
    }
    return { status: sent.response.status, body: await sent.response.json() };
  },
  /** The headers of the next request, which is not sent. */
  async sign(path: string): Promise<ReadonlyArray<Header>> {
    let headers: ReadonlyArray<Header> = [];
    await sendSigned("GET", path, "", async (signature) => {
      headers = signature;
      return new Response();
    });
    return headers;
  },
};

declare global {
  var pairing: typeof tools;
}
globalThis.pairing = tools;
