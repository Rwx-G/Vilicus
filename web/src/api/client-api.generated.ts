// Generated from crates/vilicus-proto/src/client by its tests, which fail when this file is not what they print.
// Never edit or format it. To write it again: VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto generated

/** An id: a UUIDv7 in lowercase hyphenated text. Nothing is read from it. */
export type Id = string;

/** An instant in UTC, as `Date.toISOString` writes it. */
export type Timestamp = string;

/** The decimal digits of an integer below 2^64, which a number would round: see `values.ts`. */
export type Uint64 = string;

/** Bytes in base64url without padding: see `values.ts`. */
export type Base64Url = string;

export type ErrorCode =
  | "gateway.bad_host"
  | "gateway.not_found"
  | "gateway.method_not_allowed"
  | "gateway.body_refused"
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
  | "error.gateway.body_refused"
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
  readonly code: ErrorCode;
  /** The key of the message to show, in the catalogs. */
  readonly message_key: ErrorMessageKey;
  /** Whether the call may be sent again. One whose outcome is unknown is told to the member, never sent again blindly. */
  readonly retry_class: RetryClass;
}

/** What anybody who reaches the Gateway may know of the instance. */
export interface InstanceState {
  /** Whether it has its first administrator: a client shows the setup page until then. */
  readonly bootstrap_complete: boolean;
}

/** Every request a client can make. */
export const routes = {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  instance: { method: "GET", path: "/api/v1/instance", changesState: false },
} as const;

/** What each of them is answered, when it is not an `ApiError`. */
export interface Answers {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  readonly instance: InstanceState;
}
