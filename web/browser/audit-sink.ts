/**
 * The client with the element of the remote audit sink (Story 11.6) in the place of its page: no route of the product
 * leads there before the instance admin can sign in as one (Story 8.4). The tests serve this module in the place of the
 * client's.
 */
import "../src/main.ts";
import "../src/audit-sink.ts";

declare global {
  var showAuditSink: () => void;
}

globalThis.showAuditSink = () => {
  document.body.replaceChildren(document.createElement("vilicus-audit-sink"));
};
