import { css, html, type TemplateResult } from "lit";

import type {
  AlertSubject,
  AlertToAdministrator,
  AlertToAdults,
  ShownAccountChange,
  ShownActor,
  ShownMember,
  ShownPartition,
  SuspensionCause,
} from "./api/client-api.generated.ts";
import { whoOf } from "./audit-who.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import type { pages } from "./pages.ts";
import { isMessageKey, type TextKey, text } from "./text.ts";

/**
 * What an alert says, from its kind and its fields (Story 9.16, D213).
 *
 * The Core sends no sentence. This module does not compile while a kind of alert has no text of what happened or none
 * of what to do, or while one of its fields has no words of its own. What somebody typed is in a block of its own, and nothing
 * becomes markup.
 */

/** A kind of alert, with whom it is raised for. */
type Kind = `adults.${AlertToAdults["kind"]}` | `administrator.${AlertToAdministrator["kind"]}`;

const happened = (kind: Kind) => `alert.${kind}` as const satisfies TextKey;
const toDo = (kind: Kind) => `alert.${kind}.do` as const satisfies TextKey;

export interface Words {
  readonly title: TextKey;
  readonly toDo: TextKey;
}

/** What is said of `subject`. A page that is older than the server says that it does not know what happened. */
export function wordsOf(subject: AlertSubject): Words {
  const kind = `${subject.kind}.${subject.value.kind}` as Kind;
  return isMessageKey(happened(kind))
    ? { title: happened(kind), toDo: toDo(kind) }
    : { title: "alerts.unknown", toDo: "alerts.unknown.do" };
}

/** The pages on which the instance admin can do something about an alert. */
const LEADS: Partial<Record<Kind, { readonly path: keyof typeof pages; readonly title: TextKey }>> = {
  "adults.private_destination_named": { path: "/private-destinations", title: "private.title" },
  "adults.private_destination_removed": { path: "/private-destinations", title: "private.title" },
  "adults.audit_sink_set": { path: "/audit-sink", title: "sink.title" },
  "adults.audit_sink_removed": { path: "/audit-sink", title: "sink.title" },
  "adults.audit_sink_unreached": { path: "/audit-sink", title: "sink.title" },
};

export const leadOf = (subject: AlertSubject): (typeof LEADS)[Kind] =>
  LEADS[`${subject.kind}.${subject.value.kind}` as Kind];

/** What a field is shown as, by what it is. The words come from the table below, for each kind anew. */
type MemberWay = { readonly shownAs: "member"; readonly titled: TextKey };
type ActorWay = { readonly shownAs: "actor"; readonly titled: TextKey };
/** Who did it, in the words that the audit log has for it. */
type DoerWay = { readonly shownAs: "doer" };
/** Whose passphrase was typed at the server, which does not say who typed it: the audit log has it in the same words. */
type AtHostWay = { readonly shownAs: "at_host" };
type PartitionWay = { readonly shownAs: "partition"; readonly titled: TextKey };
type FlagWay = { readonly shownAs: "flag"; readonly yes?: TextKey; readonly no?: TextKey };
type CauseWay = { readonly shownAs: "cause" };
type ChangeWay = { readonly shownAs: "change" };
type PortWay = { readonly shownAs: "port" };
type WordsWay =
  /** Somebody typed it. */
  | { readonly shownAs: "foreign"; readonly titled: TextKey }
  /** A word of Vilicus itself: what a part of it is called, or a number of the server. */
  | { readonly shownAs: "word"; readonly titled: TextKey }
  | { readonly shownAs: "count"; readonly says: CountKey }
  | { readonly shownAs: "megabytes"; readonly says: "alert.field.available" | "alert.field.required" }
  | { readonly shownAs: "instant"; readonly says: InstantKey };
type Way = MemberWay | ActorWay | DoerWay | AtHostWay | PartitionWay | FlagWay | CauseWay | ChangeWay | PortWay | WordsWay;

type CountKey =
  | "alert.field.passkeys"
  | "alert.field.devices"
  | "alert.field.revoked_passkeys"
  | "alert.field.revoked_devices"
  | "alert.field.passkeys_then"
  | "alert.field.devices_then"
  | "alert.field.paired_then"
  | "alert.field.kept_passkeys"
  | "alert.field.unpaired_devices"
  | "alert.field.logs"
  | "alert.field.entries_before"
  | "alert.field.entries_now";
type InstantKey = "alert.field.at" | "alert.field.asked_at" | "alert.field.ends_at";

type WayOf<Value> = [Value] extends [boolean]
  ? FlagWay
  : [Value] extends [number]
    ? PortWay
    : [Value] extends [SuspensionCause]
      ? CauseWay
      : [Value] extends [string]
        ? WordsWay
        : [Value] extends [ShownAccountChange]
          ? ChangeWay
          : [Value] extends [ShownActor]
            ? ActorWay | DoerWay
            : [Value] extends [ShownPartition]
              ? PartitionWay
              : [Value] extends [ShownMember]
                ? MemberWay | AtHostWay
                : never;

type Carried<Union, Name> = Extract<Union, { readonly kind: Name; readonly value: unknown }> extends { readonly value: infer About }
  ? About
  : Record<never, never>;
type AboutOf<Each extends Kind> = Each extends `adults.${infer Name}`
  ? Carried<AlertToAdults, Name>
  : Each extends `administrator.${infer Name}`
    ? Carried<AlertToAdministrator, Name>
    : never;

const MEMBER = { shownAs: "member", titled: "alert.field.member" } as const;
const AT_HOST = { shownAs: "at_host" } as const;
const SERVER = { host: { shownAs: "foreign", titled: "alert.field.server" }, port: { shownAs: "port" } } as const;
const AT = { shownAs: "instant", says: "alert.field.at" } as const;
const ASKED_AT = { shownAs: "instant", says: "alert.field.asked_at" } as const;
const ENDS_AT = { shownAs: "instant", says: "alert.field.ends_at" } as const;
const CAUSE = { shownAs: "cause" } as const;
const FROM_HOST = { shownAs: "flag", yes: "alert.field.from_host", no: "alert.field.not_from_host" } as const;
const JOINED_WITH = {
  passkeys: { shownAs: "count", says: "alert.field.passkeys" },
  devices: { shownAs: "count", says: "alert.field.devices" },
} as const;
const REACHED = {
  is_public: { shownAs: "flag", yes: "alert.field.public", no: "alert.field.not_public" },
  has_overlay: { shownAs: "flag", yes: "alert.field.overlay" },
} as const;
const FILE = {
  module: { shownAs: "word", titled: "alert.field.module" },
  partition: { shownAs: "partition", titled: "alert.field.partition" },
} as const;
const EVENT = {
  ...FILE,
  consumer: { shownAs: "word", titled: "alert.field.consumer" },
  dead_letter: { shownAs: "word", titled: "alert.field.dead_letter" },
} as const;
const CHANGED = {
  change: { shownAs: "change" },
  passkeys_then: { shownAs: "count", says: "alert.field.passkeys_then" },
  devices_then: { shownAs: "count", says: "alert.field.paired_then" },
  at: AT,
} as const;
const SOCKET = { shownAs: "word", titled: "alert.field.socket" } as const;

/**
 * How each field of each kind is shown, in this order. A kind that is missing does not compile, nor does a field: whoever
 * adds one says what it is called there. The same name can mean something else in another kind, and a wrong word of who
 * did something is an accusation.
 */
const FIELDS: { readonly [Each in Kind]: { readonly [Field in keyof AboutOf<Each>]-?: WayOf<NonNullable<AboutOf<Each>[Field]>> } } = {
  "adults.member_key_refused": { member: MEMBER },
  "adults.wrappers_refused": {},
  "adults.security_delays_suspended": { cause: CAUSE },
  "adults.suspension_acknowledged": {
    by: { shownAs: "doer" },
    is_own: { shownAs: "flag", yes: "alert.field.is_own" },
  },
  "adults.wrappers_missing": {},
  "adults.passkey_counter": { member: MEMBER },
  "adults.wrappers_unchecked": {},
  "adults.wrapper_write_missing": {},
  "adults.core_db_behind": {},
  "adults.certificate_expiring": { ends_at: ENDS_AT },
  "adults.audit_chain_broken": {},
  "adults.private_destination_named": {
    ...SERVER,
    range: { shownAs: "foreign", titled: "alert.field.range" },
    replaced: { shownAs: "foreign", titled: "alert.field.replaced" },
    at: AT,
  },
  "adults.member_enrolled": { member: MEMBER, ...JOINED_WITH, from_host: FROM_HOST },
  "adults.private_destination_removed": { ...SERVER, has_sink: { shownAs: "flag", yes: "alert.field.has_sink" }, at: AT },
  "adults.audit_sink_set": { ...SERVER, at: AT },
  "adults.audit_sink_removed": { ...SERVER, at: AT },
  "adults.audit_sink_unreached": { ...SERVER, at: AT },
  "adults.administrator_recovered": { at: AT },
  "adults.admin_code_replacing": { at: ASKED_AT },
  "adults.administrator_unchecked": { at: AT },
  "adults.wrong_passphrases_at_host": { member: MEMBER },
  "adults.adult_added": { member: MEMBER, in_name_of: AT_HOST, ...JOINED_WITH },
  "adults.addition_ended": { member: { shownAs: "member", titled: "alert.field.not_added" }, in_name_of: AT_HOST },
  "adults.adult_admitted": { member: MEMBER, answered_by: { shownAs: "member", titled: "alert.field.answered_by" } },
  "adults.addition_taken_over": { member: { shownAs: "member", titled: "alert.field.added" }, by: { shownAs: "doer" } },
  "adults.adult_refused": {
    member: { shownAs: "member", titled: "alert.field.refused" },
    by: { shownAs: "doer" },
    in_name_of: AT_HOST,
    is_own: { shownAs: "flag", yes: "alert.field.answered" },
  },
  "adults.member_suspended": {
    member: MEMBER,
    in_name_of: AT_HOST,
    kept_passkeys: { shownAs: "count", says: "alert.field.kept_passkeys" },
    unpaired_devices: { shownAs: "count", says: "alert.field.unpaired_devices" },
    at: AT,
  },
  "adults.exposure_changing": { ...REACHED, at: ASKED_AT },
  "adults.exposure_changed": { is_as_asked: { shownAs: "flag", no: "alert.field.not_as_asked" }, ...REACHED, at: AT },
  "adults.exposure_unknown": { at: AT },
  "adults.device_paired": {
    member: MEMBER,
    passkeys_then: { shownAs: "count", says: "alert.field.passkeys_then" },
    devices_then: { shownAs: "count", says: "alert.field.devices_then" },
    at: AT,
  },
  "adults.member_reenrolled": {
    member: MEMBER,
    revoked_passkeys: { shownAs: "count", says: "alert.field.revoked_passkeys" },
    revoked_devices: { shownAs: "count", says: "alert.field.revoked_devices" },
    passkeys_then: { shownAs: "count", says: "alert.field.passkeys_then" },
    devices_then: { shownAs: "count", says: "alert.field.devices_then" },
    at: AT,
  },
  "adults.kill_switch_triggered": { by: { shownAs: "doer" }, at: AT },
  "adults.kill_switch_lifted": { by: { shownAs: "doer" }, at: AT },
  "adults.account_changed": { whose: { shownAs: "actor", titled: "alert.field.account" }, ...CHANGED },
  "administrator.migration_failed": FILE,
  "administrator.newer_than_code": FILE,
  "administrator.dead_letter": EVENT,
  "administrator.module_faulted": FILE,
  "administrator.event_expired": EVENT,
  "administrator.no_space_to_migrate": {
    ...FILE,
    available: { shownAs: "megabytes", says: "alert.field.available" },
    required: { shownAs: "megabytes", says: "alert.field.required" },
  },
  "administrator.file_not_served": FILE,
  "administrator.malformed_outbox_row": FILE,
  "administrator.link_refused": FILE,
  "administrator.consumer_stuck": { ...FILE, consumer: { shownAs: "word", titled: "alert.field.stuck_consumer" } },
  "administrator.clocks_moved": { cause: CAUSE },
  "administrator.core_db_opened_late": {},
  "administrator.intruder_refused": { socket: SOCKET },
  "administrator.socket_stuck": { socket: SOCKET },
  "administrator.egress_proxy_away": {},
  "administrator.audit_writer_away": {},
  "administrator.audit_spool_full": {},
  "administrator.audit_spool_altered": {},
  "administrator.audit_entry_lost": {},
  "administrator.audit_entry_refused": {},
  "administrator.audit_log_replaced": {
    logs: { shownAs: "count", says: "alert.field.logs" },
    entries_before: { shownAs: "count", says: "alert.field.entries_before" },
  },
  "administrator.audit_end_lost": {
    entries_before: { shownAs: "count", says: "alert.field.entries_before" },
    entries_now: { shownAs: "count", says: "alert.field.entries_now" },
  },
  "administrator.audit_end_unchecked": {},
  "administrator.audit_chain_broken": {},
  "administrator.audit_chain_unchecked": {},
  "administrator.member_enrolled": { member: MEMBER, from_host: FROM_HOST },
  "administrator.household_unknown": {},
  "administrator.gateway_socket_missing": {},
  "administrator.certificate_expiring": { ends_at: ENDS_AT },
  "administrator.notifications_held": { recipient: { shownAs: "actor", titled: "alert.field.recipient" } },
  "administrator.administrator_unchecked": { at: AT },
  "administrator.account_changed": CHANGED,
  "administrator.alerts_dropped": {},
};

const MEGABYTE = 1_000_000;
const megabytes = (bytes: string): number => Math.trunc(Number(bytes) / MEGABYTE);

const CAUSES = {
  clock_jump: "alert.cause.clock_jump",
  clock_behind: "alert.cause.clock_behind",
  delay_disagreement: "alert.cause.delay_disagreement",
} as const satisfies Record<SuspensionCause, TextKey>;

const CHANGES = {
  passkey_added: "alert.change.passkey_added",
  passkey_removed: "alert.change.passkey_removed",
  device_removed: "alert.change.device_removed",
  passphrase: "alert.change.passphrase",
  passphrase_and_keys: "alert.change.passphrase_and_keys",
  destination: "alert.change.destination",
} as const satisfies Record<ShownAccountChange["kind"], TextKey>;

/** What an alert carries beside its sentences, each part apart. */
class AlertParts extends Component {
  static override properties = {
    about: { attribute: false },
  };

  static override styles = [
    controls,
    css`
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      code {
        overflow-wrap: anywhere;
      }
    `,
  ];

  declare about: AlertSubject | undefined;

  constructor() {
    super();
    this.about = undefined;
  }

  protected override render(): TemplateResult {
    const { about } = this;
    // A page that does not know the kind may not know its fields either.
    if (about === undefined || wordsOf(about).title === "alerts.unknown" || !("value" in about.value)) {
      return html``;
    }
    const ways: Readonly<Record<string, Way>> = FIELDS[`${about.kind}.${about.value.kind}` as Kind];
    const carried = new Map<string, unknown>(Object.entries(about.value.value));
    return html`${Object.entries(ways).map(([field, way]) => this.shownField(way, carried.get(field)))}`;
  }

  /** A field that the alert carries, or nothing where it has none. What is carried is what the API says it is. */
  private shownField(way: Way, carried: unknown): TemplateResult {
    if (carried === undefined) {
      return html``;
    }
    switch (way.shownAs) {
      case "member":
        return html`${this.headed(way.titled)}${this.member(carried as ShownMember)}`;
      case "actor":
        return html`${this.headed(way.titled)}${this.actor(carried as ShownActor)}`;
      case "doer":
        return this.doer(carried as ShownActor);
      case "at_host":
        return this.atHost(carried as ShownMember);
      case "partition":
        return html`${this.headed(way.titled)}${this.partition(carried as ShownPartition)}`;
      case "foreign":
        return html`${this.headed(way.titled)}${this.foreign(carried as string)}`;
      case "word":
        return html`${this.headed(way.titled)}${this.ofVilicus(carried as string)}`;
      case "flag": {
        const says = carried === true ? way.yes : way.no;
        return says === undefined ? html`` : html`<p>${text(says)}</p>`;
      }
      case "cause":
        return html`<p>${text(CAUSES[carried as SuspensionCause])}</p>`;
      case "change":
        return html`<p>${text(CHANGES[(carried as ShownAccountChange).kind])}</p>`;
      case "port":
        return html`<p>${text("private.port.is", { port: (carried as number).toString() })}</p>`;
      case "count":
        return html`<p>${text(way.says, { count: Number(carried) })}</p>`;
      case "megabytes":
        return html`<p>${text(way.says, { size: megabytes(carried as string) })}</p>`;
      case "instant":
        return html`<p>${text(way.says, { when: new Date(carried as string) })}</p>`;
    }
  }

  private headed(key: TextKey): TemplateResult {
    return html`<p class="part">${text(key)}</p>`;
  }

  private foreign(words: string): TemplateResult {
    return html`<vilicus-foreign-text .foreign=${{ foreign: words }}></vilicus-foreign-text>`;
  }

  /** A word of Vilicus itself: what a part of it is called, or a number of the server. */
  private ofVilicus(word: string): TemplateResult {
    return html`<p><code>${text("text.foreign", { words: word })}</code></p>`;
  }

  private member({ name: chosen, is_you: isYou }: ShownMember): TemplateResult {
    if (isYou) {
      return html`<p>${text("audit.by.you")}</p>`;
    }
    return chosen === undefined
      ? html`<p>${text("alert.who.gone")}</p>`
      : html`<p class="quiet">${text("alert.who.named")}</p>${this.foreign(chosen)}`;
  }

  /** Who did it, as an entry of the audit log says it. */
  private by(kind: "own" | "administrator" | "at_host" | "nobody"): TemplateResult {
    const principal = kind === "nobody" ? "Cli" : "Member";
    return html`<p>${text("audit.by", { who: text(whoOf({ principal, whose: { kind } })) })}</p>`;
  }

  private doer(who: ShownActor): TemplateResult {
    if (who.kind !== "member") {
      return this.by(who.kind === "host" ? "nobody" : "administrator");
    }
    return who.value.is_you
      ? this.by("own")
      : html`${this.headed("alert.field.by")}${this.member(who.value)}`;
  }

  private atHost(who: ShownMember): TemplateResult {
    return who.is_you
      ? this.by("at_host")
      : html`${this.headed("alert.field.in_name_of")}${this.member(who)}`;
  }

  private actor(who: ShownActor): TemplateResult {
    return who.kind === "member" ? this.member(who.value) : html`<p>${text("alert.who.administrator")}</p>`;
  }

  private partition(whose: ShownPartition): TemplateResult {
    switch (whose.kind) {
      case "member":
        return this.member(whose.value);
      case "household":
        return html`<p>${text("alert.whose.household")}</p>`;
      case "home":
        return html`<p>${text("alert.whose.home")}</p>`;
    }
  }
}
customElements.define("vilicus-alert-parts", AlertParts);
