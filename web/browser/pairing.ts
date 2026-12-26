/**
 * What the browser tests do with the client's own device module (src/device.ts), in the page and beside the client: no
 * page of the product pairs a browser yet. Bytes are in hexadecimal, as for the Core of the testbed.
 */
import type { Base64Url, Id } from "../src/api/client-api.generated.ts";
import { type Header, type NewDevice, inTurn, newDevice, openSession, type Unsigned } from "../src/device.ts";

const hexOf = (text: string) => Uint8Array.fromBase64(text, { alphabet: "base64url" }).toHex();

let made: NewDevice;

const tools = {
  async make(context: string): Promise<{ key: string; proof: string }> {
    made = await newDevice(Uint8Array.fromHex(context));
    return { key: hexOf(made.key), proof: hexOf(made.proof) };
  },
  keep: (id: Id): Promise<void> => made.keep("member", { id, userHandle: "" as string as Base64Url }),
  /** Keeps the session `id`, as after a login. */
  open: async (id: Base64Url): Promise<void> => {
    await openSession(async () => id, (own) => own, "member");
  },
  /** Reads `path` once, whatever comes of it. */
  async read(path: string): Promise<{ status: number; body: unknown }> {
    const sent = await inTurn(async (turn) => {
      const signed = await turn.sign("GET", path, "");
      return signed.kind === "unsigned" ? signed : fetch(path, { headers: [...signed.signature] });
    });
    if ("why" in sent) {
      throw new Error(sent.why);
    }
    return { status: sent.status, body: await sent.json() };
  },
  /** The headers of the next request, which is not sent. */
  async sign(path: string): Promise<ReadonlyArray<Header>> {
    const signed = await inTurn((turn) => turn.sign("GET", path, ""));
    return signed.kind === "signed" ? signed.signature : [];
  },
  /** Holds the turn of this tab until it is closed. */
  hold(): Promise<void> {
    return new Promise((resolve, reject) => {
      const take = async () => {
        const { why } = await inTurn<Unsigned>(() => {
          resolve();
          return new Promise(() => {});
        });
        // Its turn may not come in time: on a busy host another tab has it for longer than a tab waits.
        await (why === "busy" ? take() : reject(new Error(why)));
      };
      void take();
    });
  },
};

declare global {
  var pairing: typeof tools;
}
globalThis.pairing = tools;
