/**
 * The client with the element that names the private destinations (Story 11.7) in the place of its page: no route of the
 * product leads there before the instance admin can sign in as one (Story 8.4). The tests serve this module in the
 * place of the client's.
 */
import "../src/main.ts";
import "../src/private-destinations.ts";

declare global {
  var showDestinations: () => void;
}

globalThis.showDestinations = () => {
  document.body.replaceChildren(document.createElement("vilicus-private-destinations"));
};
