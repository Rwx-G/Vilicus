import type { ExternalLink, ExternalLinks } from "./api/client-api.generated.ts";
import { hasFields } from "./api/request.ts";
import type { TextKey } from "./text.ts";

/** What a member is told of a link of external content, which a stranger wrote. */
export interface LinkView {
  /** What the content shows for it. It proves nothing. */
  readonly shown: string;
  /** Where it leads, whole, in the characters a browser sends; `null` when it is too long to show. */
  readonly address: string | null;
  /** The host in it: what says whose site it is. */
  readonly host: string | null;
  /** What follows it. */
  readonly what: TextKey;
  readonly warnings: ReadonlyArray<TextKey>;
}

/** What a browser does with an address by its scheme. The rest is for whatever program of the device takes it. */
const KINDS: ReadonlyArray<readonly [RegExp, TextKey]> = [
  [/^https?:/, "content.link.web"],
  [/^mailto:/, "content.link.mail"],
  [/^(?:tel|sms):/, "content.link.phone"],
  [/^(?:javascript|vbscript|data|blob):/, "content.link.script"],
];

export function linkViewOf({ shown, address }: ExternalLink): LinkView {
  const plain = { shown, host: null, warnings: [] };
  if (address === undefined) {
    return { ...plain, address: null, what: "content.link.too_long" };
  }
  if (!URL.canParse(address)) {
    return { ...plain, address, what: "content.link.incomplete" };
  }
  // As the browser takes it: a host in letters of another alphabet reads `xn--` here, and a backslash is a slash.
  const url = new URL(address);
  const what = KINDS.find(([scheme]) => scheme.test(url.href))?.[1] ?? "content.link.app";
  if (what !== "content.link.web") {
    return { ...plain, address: url.href, what };
  }
  const warnings: TextKey[] = [];
  if (url.username !== "" || url.password !== "") {
    warnings.push("content.link.user");
  }
  if (/(?:^|\.)xn--/.test(url.host)) {
    warnings.push("content.link.lookalike");
  }
  return { shown, address: url.href, host: url.host, what, warnings };
}

export function isExternalLinks(value: unknown): value is ExternalLinks {
  return (
    hasFields(value) &&
    typeof value["is_whole"] === "boolean" &&
    Array.isArray(value["links"]) &&
    value["links"].every(isExternalLink)
  );
}

function isExternalLink(value: unknown): value is ExternalLink {
  return (
    hasFields(value) &&
    typeof value["shown"] === "string" &&
    (value["address"] === undefined || typeof value["address"] === "string")
  );
}
