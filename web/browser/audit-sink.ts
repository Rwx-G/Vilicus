/**
 * The client with the element of the remote audit sink (Story 11.6) alone, for an instance admin whose setup is not
 * done. The tests serve this module in the place of the client's.
 */
import "../src/main.ts";
import "../src/audit-sink.ts";

declare global {
  var showAuditSink: () => void;
}

globalThis.showAuditSink = () => {
  document.body.replaceChildren(document.createElement("vilicus-audit-sink"));
};
