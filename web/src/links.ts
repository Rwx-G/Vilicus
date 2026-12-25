import type { ExternalLink, ExternalLinks } from "./api/client-api.generated.ts";
import { hasFields } from "./api/request.ts";
import type { TextKey } from "./text.ts";

/** What a member is told of a link of external content, which a stranger wrote. */
export interface LinkView {
  /** What the content shows for it. It proves nothing. */
  readonly shown: string;
  /** Where it leads, whole, in the characters a browser sends; `null` when it is too long to show. */
  readonly address: string | null;
  /** The host in it, if it has one: what says whose it is. */
  readonly host: Host | null;
  /** What follows it. */
  readonly what: TextKey;
  readonly warnings: ReadonlyArray<TextKey>;
  /** Whether a member is helped to copy the address: only a website, a mail address or a phone number. */
  readonly isToCopy: boolean;
}

/** A host in two parts, since whoever holds a name gives out all that is before it. */
export interface Host {
  /** What is before the end of a long one; empty for another. */
  readonly beginning: string;
  /**
   * Its end, with the name somebody registered. How much of a host that is only a list of all suffixes says: three parts
   * have it for nearly all, and so may show one part more than is registered.
   */
  readonly ending: string;
}

function hostOf(host: string): Host {
  const parts = /^(.*\.)([^.]*\.[^.]*\.[^.]+\.?)$/.exec(host);
  const isAddress = /(?:^|\.)\d+(?::\d+)?$/.test(host);
  const [, beginning = "", ending = ""] = parts ?? [];
  return parts === null || isAddress ? { beginning: "", ending: host } : { beginning, ending };
}

/**
 * What a browser does with an address by its scheme. The rest is for whatever program of the device takes it, and may
 * start one.
 */
const KINDS: ReadonlyArray<readonly [RegExp, TextKey]> = [
  [/^https?:/, "content.link.web"],
  [/^mailto:/, "content.link.mail"],
  [/^(?:tel|sms):/, "content.link.phone"],
  [/^(?:javascript|vbscript|data|blob):/, "content.link.script"],
];

export function linkViewOf({ shown, address }: ExternalLink): LinkView {
  const plain = { shown, host: null, warnings: [], isToCopy: false };
  if (address === undefined) {
    return { ...plain, address: null, what: "content.link.too_long" };
  }
  if (!URL.canParse(address)) {
    return { ...plain, address, what: "content.link.incomplete" };
  }
  // As the browser takes it: a host in letters of another alphabet reads `xn--` here, and a backslash is a slash.
  const url = new URL(address);
  const what = KINDS.find(([scheme]) => scheme.test(url.href))?.[1] ?? "content.link.app";
  const isToCopy = what !== "content.link.script" && what !== "content.link.app";
  const warnings: TextKey[] = isToCopy ? [] : ["content.link.runs"];
  if (url.host === "") {
    return { ...plain, address: url.href, what, warnings, isToCopy };
  }
  const host = hostOf(url.host);
  if (url.username !== "" || url.password !== "") {
    warnings.push("content.link.user");
  }
  // Nobody takes `www` alone for the name of another.
  if (host.beginning !== "" && host.beginning !== "www.") {
    warnings.push("content.link.long_name");
  }
  if (/(?:^|\.)xn--/.test(url.host)) {
    warnings.push("content.link.lookalike");
  }
  return { shown, address: url.href, host, what, warnings, isToCopy };
}

export function isExternalLinks(value: unknown): value is ExternalLinks {
  return (
    hasFields(value) &&
    typeof value["is_whole"] === "boolean" &&
    typeof value["has_all_links"] === "boolean" &&
    (value["frame_ticket"] === undefined || typeof value["frame_ticket"] === "string") &&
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
