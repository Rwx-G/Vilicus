/**
 * The pages of the client. The build gives their paths to the Gateway, which answers each with the one HTML
 * document (`web/build.mjs`); that document then shows the page of its path.
 */
export const pages = {
  "/": "home",
  "/admin-recovery": "admin_recovery",
  "/enroll": "enroll_from_host",
  "/pair": "pair",
  "/reenroll": "reenroll",
  "/check": "check",
  "/profile": "profile",
  "/members": "members",
  "/private-destinations": "private_destinations",
  "/audit-sink": "audit_sink",
  "/additions": "additions",
  "/alerts": "alerts",
  "/audit-log": "audit_log",
  "/devices": "devices",
} as const satisfies Record<`/${string}`, string>;

export type Page = (typeof pages)[keyof typeof pages] | "not_found";

export function pageAt(path: string): Page {
  return isPath(path) ? pages[path] : "not_found";
}

function isPath(path: string): path is keyof typeof pages {
  return Object.hasOwn(pages, path);
}
