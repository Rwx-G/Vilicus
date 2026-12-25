// Generated from crates/vilicus-proto/src/client by its tests, which fail when this file is not what they print.
// Never edit or format it. To write it again: VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto generated

/**
 * # What a client does with what it does not know
 *
 * A client may be older than its server, and something else may answer in the place of the Gateway.
 *
 * - An error whose code it does not know: it goes by the `retry_class`, and shows a general message.
 * - A `retry_class` it does not know: it takes it for `unknown_outcome`.
 * - A field of an answer it does not know: it leaves it out of account.
 * - A new variant of a choice, or a new name in a closed set, other than an error, comes in an answer only under a new version of the path. An older client never meets one.
 * - An answer that is not of its declared type and has no error either, such as one that the HTTP library of the Gateway refuses itself (400 or 431 without a body) or one of a reverse proxy: a request that changes nothing may be sent again; that of a call is taken for `unknown_outcome`.
 * - A call sent again keeps its `call_id` and its body. The server does not tell it from a new one yet, so a client does not send again by itself a call of unknown outcome.
 * - A new field of a request is optional, or comes under a new version of the path: the server would refuse an older client, which leaves it out.
 *
 * The server is never as lenient: what a client sends and the server does not know is refused.
 */

declare const form: unique symbol;

/** Text in one form. A client gets such a value in an answer, or from a function of `values.ts`. */
type TextOf<Form extends string> = string & { readonly [form]: Form };

/** An id: a UUIDv7 in lowercase hyphenated text. Nothing is read from it. */
export type Id = TextOf<"Id">;

/** The id of a call: a UUID in lowercase hyphenated text. */
export type CallId = TextOf<"CallId">;

/** An instant in UTC, as `Date.toISOString` writes it. */
export type Timestamp = TextOf<"Timestamp">;

/** The decimal digits of an integer below 2^64, which a number would round. */
export type Uint64 = TextOf<"Uint64">;

/** Bytes in base64url without padding. */
export type Base64Url = TextOf<"Base64Url">;

/** An integer from 0 to 65535. TypeScript has no type for a range: the server refuses any other number. */
export type Uint16 = number;

declare const unknown: unique symbol;

/**
 * A name that a newer server has and this file does not. It is in the type so that whoever handles each known name
 * has to handle this one too: a `switch` needs its `default`, and a table of the known names is not looked up.
 */
export type Unknown = string & { readonly [unknown]: true };

export type ErrorCode =
  | "gateway.bad_host"
  | "gateway.not_found"
  | "gateway.method_not_allowed"
  | "gateway.query_refused"
  | "gateway.body_refused"
  | "gateway.body_invalid"
  | "gateway.body_too_large"
  | "gateway.core_unavailable"
  | "gateway.outcome_unknown"
  | "gateway.unexpected_reply"
  | "core.stopping"
  | "core.busy"
  | "core.no_answer"
  | "core.unsendable"
  | "core.unsupported";

export type ErrorMessageKey =
  | "error.gateway.bad_host"
  | "error.gateway.not_found"
  | "error.gateway.method_not_allowed"
  | "error.gateway.query_refused"
  | "error.gateway.body_refused"
  | "error.gateway.body_invalid"
  | "error.gateway.body_too_large"
  | "error.gateway.core_unavailable"
  | "error.gateway.outcome_unknown"
  | "error.gateway.unexpected_reply"
  | "error.core.stopping"
  | "error.core.busy"
  | "error.core.no_answer"
  | "error.core.unsendable"
  | "error.core.unsupported";

export type RetryClass =
  | "retryable"
  | "not_retryable"
  | "unknown_outcome";

/** Why a request was refused. It has no place for a detail: whoever finds one says it in the log of the host. */
export interface ApiError {
  /** It never changes its meaning, so a client may branch on it. */
  readonly code: ErrorCode | Unknown;
  /** The key of the message to show, in the catalogs. */
  readonly message_key: ErrorMessageKey | Unknown;
  /** Whether the call may be sent again. One whose outcome is unknown is told to the member, never sent again blindly. */
  readonly retry_class: RetryClass | Unknown;
}

/**
 * The body of a request that may change something. The client makes the id, once for each call, before it
 * puts it in any queue. The server does not recognise a call that is sent again yet: it would do it twice.
 */
export interface Call<Body> {
  /** The id of the call. */
  readonly call_id: CallId;
  /** What is asked. */
  readonly body: Body;
}

/** What anybody who reaches the Gateway may know of the instance. */
export interface InstanceState {
  /** Whether it has its first administrator: a client shows the setup page until then. */
  readonly bootstrap_complete: boolean;
}

/** A link of external content. Both of its parts are what a stranger wrote. */
export interface ExternalLink {
  /**
   * What the content shows for it, cut when it is long, without the characters that change the order of others
   * or show nothing. It may be empty.
   */
  readonly shown: string;
  /**
   * Where it leads, as a browser reads it: whole, and in ASCII, what is not being percent-encoded. It may be no
   * address of a page, or none at all. Absent when it is too long to be shown.
   */
  readonly address?: string;
}

/** Where the links of external content lead. Nothing in the frame of the content can be followed (D139). */
export interface ExternalLinks {
  /** The links that go somewhere, in the order of the content. */
  readonly links: ReadonlyArray<ExternalLink>;
  /**
   * Whether the frame shows all of the text. It does not when the content is too long, or when something in it
   * that is not shown takes the rest with it.
   */
  readonly is_whole: boolean;
  /** Whether these are all the links there are in what the frame shows: no more than some are told. */
  readonly has_all_links: boolean;
  /**
   * Whether the Gateway serves the frame at all. Where it does not, a browser would have a page of its own there,
   * and a client shows no frame.
   */
  readonly has_frame: boolean;
}

/** Every request a client can make. The path of one that takes an id goes on with `/` and the id. */
export const routes = {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  instance: { method: "GET", path: "/api/v1/instance", takesId: false, changesState: false },
  /** Where the links of external content lead, which a client shows beside the frame of the content. */
  external_links: { method: "GET", path: "/api/v1/external-content", takesId: true, changesState: false },
} as const;

/** What is sent to each of those that change something. The others take no body. */
export interface Calls {
}

/** What each of them is answered, when it is not an `ApiError`. */
export interface Answers {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  readonly instance: InstanceState;
  /** Where the links of external content lead, which a client shows beside the frame of the content. */
  readonly external_links: ExternalLinks;
}
