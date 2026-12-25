/**
 * The page of the browser tests of external content (Story 7.5): the module that takes the place of the client's. It
 * shows the record that the fragment of its address names, as a page of the client will. With a list of rights after
 * the id, it makes the frame itself, whose sandbox grants them: the tests' own controls, which no build has.
 */
import "../../src/external-content.ts";
import { beSignedIn } from "./signed.ts";

await beSignedIn();

const [record = "", rights] = decodeURIComponent(location.hash.slice(1)).split("&");
if (rights === undefined) {
  const element = document.createElement("vilicus-external-content");
  Object.assign(element, { record });
  document.body.replaceChildren(element);
} else {
  const frame = document.createElement("iframe");
  frame.setAttribute("sandbox", rights);
  // The ticket that this Core takes for a record is made of its id (testing/vilicus-testbed/src/external.rs).
  const ticket = Uint8Array.fromHex(record.replaceAll("-", "")).toBase64({ alphabet: "base64url", omitPadding: true });
  frame.src = `https://${location.hostname}:8443/external-content/${record}/${ticket}`;
  document.body.replaceChildren(frame);
}
