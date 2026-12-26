/**
 * The client with the element that names the private destinations (Story 11.7) alone, for an instance admin whose
 * setup is not done. The tests serve this module in the place of the client's.
 */
import "../src/main.ts";
import "../src/private-destinations.ts";

declare global {
  var showDestinations: () => void;
}

globalThis.showDestinations = () => {
  document.body.replaceChildren(document.createElement("vilicus-private-destinations"));
};
