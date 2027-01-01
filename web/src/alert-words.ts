import { css, html, type TemplateResult } from "lit";

import type {
  AlertSubject,
  AlertToAdministrator,
  AlertToAdults,
  ShownActor,
  ShownMember,
  ShownPartition,
  SuspensionCause,
} from "./api/client-api.generated.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import type { pages } from "./pages.ts";
import { isMessageKey, type TextKey, text } from "./text.ts";

/**
 * What an alert says, from its kind and its fields (Story 9.16, D213).
 *
 * The Core sends no sentence. This module does not compile while a kind of alert has no text of what happened or none
 * of what to do, or while a field has no way to be shown. What somebody typed is in a block of its own, and nothing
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

/** What an alert carries, of whichever kind. */
type Carried<Each> = Each extends { readonly value: infer Value } ? Value : never;
type About = Carried<AlertToAdults> | Carried<AlertToAdministrator>;
type FieldOf<Each> = Each extends unknown ? keyof Each : never;
type Field = FieldOf<About>;
type ValueOf<Each, Key extends PropertyKey> = Each extends { readonly [Name in Key]?: infer Value } ? Value : never;
/** The fields of every kind: what an alert is read as for a field that it has. */
type Carrying = { readonly [Name in Field]: NonNullable<ValueOf<About, Name>> };

const fieldsOf = (about: About): ReadonlyArray<Field> =>
  (Object.entries(about) as ReadonlyArray<[Field, unknown]>)
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([field]) => field);

const MEGABYTE = 1_000_000;
const megabytes = (bytes: string): number => Math.trunc(Number(bytes) / MEGABYTE);

const CAUSES = {
  clock_jump: "alert.cause.clock_jump",
  clock_behind: "alert.cause.clock_behind",
  delay_disagreement: "alert.cause.delay_disagreement",
} as const satisfies Record<SuspensionCause, TextKey>;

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
    const carried = about.value.value as Carrying;
    return html`${fieldsOf(about.value.value).map((field) => this.field(field, carried))}`;
  }

  /** `field`, of an alert that carries it. This does not compile while a field is missing here. */
  private field(field: Field, about: Carrying): TemplateResult {
    switch (field) {
      case "member":
        return html`${this.headed("alert.field.member")}${this.member(about.member)}`;
      case "by":
        return html`${this.headed("alert.field.by")}${this.actor(about.by)}`;
      case "recipient":
        return html`${this.headed("alert.field.recipient")}${this.actor(about.recipient)}`;
      case "host":
        return html`${this.headed("alert.field.server")}${this.foreign(about.host)}`;
      case "port":
        return html`<p>${text("private.port.is", { port: about.port.toString() })}</p>`;
      case "range":
        return html`${this.headed("alert.field.range")}${this.foreign(about.range)}`;
      case "replaced":
        return html`${this.headed("alert.field.replaced")}${this.foreign(about.replaced)}`;
      case "has_sink":
        return about.has_sink ? html`<p>${text("alert.field.has_sink")}</p>` : html``;
      case "cause":
        return html`<p>${text(CAUSES[about.cause])}</p>`;
      case "is_own":
        return about.is_own ? html`<p>${text("alert.field.is_own")}</p>` : html``;
      case "from_host":
        return html`<p>${text(about.from_host ? "alert.field.from_host" : "alert.field.not_from_host")}</p>`;
      case "passkeys":
        return html`<p>${text("alert.field.passkeys", { count: Number(about.passkeys) })}</p>`;
      case "devices":
        return html`<p>${text("alert.field.devices", { count: Number(about.devices) })}</p>`;
      case "module":
        return html`${this.headed("alert.field.module")}${this.ofVilicus(about.module)}`;
      case "partition":
        return html`${this.headed("alert.field.partition")}${this.partition(about.partition)}`;
      case "consumer":
        return html`${this.headed("alert.field.consumer")}${this.ofVilicus(about.consumer)}`;
      case "dead_letter":
        return html`${this.headed("alert.field.dead_letter")}${this.ofVilicus(about.dead_letter)}`;
      case "socket":
        return html`${this.headed("alert.field.socket")}${this.ofVilicus(about.socket)}`;
      case "available":
        return html`<p>${text("alert.field.available", { size: megabytes(about.available) })}</p>`;
      case "required":
        return html`<p>${text("alert.field.required", { size: megabytes(about.required) })}</p>`;
      case "logs":
        return html`<p>${text("alert.field.logs", { count: Number(about.logs) })}</p>`;
      case "entries_before":
        return html`<p>${text("alert.field.entries_before", { count: Number(about.entries_before) })}</p>`;
      case "entries_now":
        return html`<p>${text("alert.field.entries_now", { count: Number(about.entries_now) })}</p>`;
      case "at":
        return html`<p>${text("alert.field.at", { when: new Date(about.at) })}</p>`;
      case "ends_at":
        return html`<p>${text("alert.field.ends_at", { when: new Date(about.ends_at) })}</p>`;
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
      return html`<p>${text("alert.who.you")}</p>`;
    }
    return chosen === undefined
      ? html`<p>${text("alert.who.gone")}</p>`
      : html`<p class="quiet">${text("alert.who.named")}</p>${this.foreign(chosen)}`;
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
