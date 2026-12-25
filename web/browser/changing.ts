/**
 * What a page of a module will do with the change stream (Story 7.8), beside the client: none of the product does yet. It
 * is a module of its own, so it hears of the stream as another tab does.
 */
import { type Changed, routes } from "../src/api/client-api.generated.ts";
import { isSessionState, readAgain } from "../src/api/request.ts";
import { followChanges, whenChanged } from "../src/changes.ts";

const heard: Array<{ changed: Changed; read: string }> = [];

declare global {
  var heard: Array<{ changed: Changed; read: string }>;
}
globalThis.heard = heard;

const gone = new AbortController();
whenChanged(async (changed) => {
  const { kind } = await readAgain(gone.signal, routes.session, isSessionState);
  heard.push({ changed, read: kind });
});
followChanges(true);
