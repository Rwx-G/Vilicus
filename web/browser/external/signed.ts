/**
 * A device and a session for the pages of these tests, whose Core looks at no signature: the client sends nothing of a
 * session without them.
 */
import type { Base64Url, Id } from "../../src/api/client-api.generated.ts";
import { newDevice, openSession } from "../../src/device.ts";

export async function beSignedIn(): Promise<void> {
  const device = await newDevice(new Uint8Array(16));
  const id = crypto.randomUUID() as string as Id;
  await device.keep("member", { id, userHandle: "" as string as Base64Url });
  await openSession(async () => "AAAAAAAAAAAAAAAAAAAAAA" as string as Base64Url, (id) => id, "member");
}
