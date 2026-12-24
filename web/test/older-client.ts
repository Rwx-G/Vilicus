/**
 * An `ApiError` as a client older than its server handles it. The compiler refuses each function that has no case
 * for a name this version does not know; the tests give one to those that have.
 */
import type {
  ApiError,
  ErrorCode,
  RetryClass,
} from "../src/api/client-api.generated.ts";

export function mayBeSentAgain(error: ApiError): boolean {
  switch (error.retry_class) {
    case "retryable":
      return true;
    case "not_retryable":
    case "unknown_outcome":
      return false;
    default:
      // As for an unknown outcome.
      return false;
  }
}

/** The path is not there, whatever else is known of the error. */
export function isMissing(error: ApiError): boolean {
  return error.code === "gateway.not_found";
}

// @ts-expect-error: no case for a retry class that is not known
export function withoutDefault(error: ApiError): boolean {
  switch (error.retry_class) {
    case "retryable":
      return true;
    case "not_retryable":
    case "unknown_outcome":
      return false;
  }
}

export function fromTable(table: Record<ErrorCode, string>, error: ApiError): string {
  // @ts-expect-error: the table has no text for a code that is not known
  return table[error.code];
}

export function asKnown(error: ApiError): RetryClass {
  // @ts-expect-error: it may be one that is not known
  return error.retry_class;
}
