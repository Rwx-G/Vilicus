// Generated from crates/vilicus-proto/src/client by its tests, which fail when this file is not what they print.
// Never edit or format it. To write it again: VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto generated

import type {
  Base64Url,
  CallId,
  Id,
  Timestamp,
  Uint16,
  Uint64,
} from "../src/api/client-api.generated.ts";

export type RetryClass =
  | "retryable"
  | "not_retryable"
  | "unknown_outcome";

/**
 * A choice
 * of three.
 */
export type Choice =
  /** It carries nothing. */
  | { readonly kind: "nothing" }
  /** It carries an id. */
  | { readonly kind: "one"; readonly value: Id }
  /** It carries a list. */
  | { readonly kind: "many"; readonly value: ReadonlyArray<Uint64> };

/** A record in a record. */
export interface Nested {
  /** A truth value. */
  readonly flag: boolean;
}

/** A record with a field of each form. */
export interface Sample {
  /** A truth value. */
  readonly flag: boolean;
  /** An integer a number holds. */
  readonly small: Uint16;
  /** One it does not. */
  readonly large: Uint64;
  /** Text. */
  readonly text: string;
  /** An id. */
  readonly id: Id;
  /** The id of a call. */
  readonly call: CallId;
  /** An instant. */
  readonly at: Timestamp;
  /** Bytes. */
  readonly bytes: Base64Url;
  /** A closed set. */
  readonly class: RetryClass;
  /** Choices, in a list. The field has the name of a keyword. */
  readonly type: ReadonlyArray<Choice>;
  /** A record that may be absent. */
  readonly nested?: Nested;
  /** Text that may be absent. */
  readonly note?: string;
}

/** What anybody who reaches the Gateway may know of the instance. */
export interface InstanceState {
  /** Whether it has its first administrator: a client shows the setup page until then. */
  readonly bootstrap_complete: boolean;
  /**
   * Until then: that the reverse proxy in front of the Gateway does not say who comes, so that nobody from the
   * internet is turned away here. The Gateway says it, and the Core never does.
   */
  readonly is_proxy_silent?: boolean;
  /**
   * Whether root did not confirm yet that its administrator is the operator: a passkey that is refused then says
   * that somebody else may be. Whoever reaches the Gateway may know it, since they could see it from a sign-in.
   */
  readonly is_unconfirmed?: boolean;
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

/** Every request a client can make. The path of one that takes an id goes on with `/` and the id, and one that is in a session is signed. */
export const routes = {
  /** It reads. */
  look: { method: "GET", path: "/api/v1/sample", takesId: false, changesState: false, inSession: false },
  /** It changes something. */
  change: { method: "POST", path: "/api/v1/sample", takesId: false, changesState: true, inSession: false },
} as const;

/** What is sent to each of those that change something. The others take no body. */
export interface Calls {
  /** It changes something. */
  readonly change: Call<Nested>;
}

/** What each of them is answered, when it is not an `ApiError`. */
export interface Answers {
  /** It reads. */
  readonly look: InstanceState;
  /** It changes something. */
  readonly change: InstanceState;
}

/** `T`, whose forms may be any text: what is checked of a literal here is all but these. */
type Plain<T> = T extends Base64Url | CallId | Id | Timestamp | Uint64
  ? string
  : T extends object
    ? { [Key in keyof T]: Plain<T[Key]> }
    : T;

export const accepted: ReadonlyArray<Plain<Sample>> = [
  {"flag":false,"small":0,"large":"0","text":"","id":"017f22e2-79b0-7cc3-98c4-dc0c0c07398f","call":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","at":"0000-01-01T00:00:00.000Z","bytes":"","class":"retryable","type":[]},
  {"flag":true,"small":65535,"large":"18446744073709551615","text":"é🏠 \"\\/\b\t\n\f\r\u0001\u001f </script>","id":"017f22e2-79b0-7cc3-98c4-dc0c0c07398f","call":"017f22e2-79b0-7cc3-98c4-dc0c0c07398f","at":"9999-12-31T23:59:59.999Z","bytes":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_w","class":"unknown_outcome","type":[{"kind":"nothing"},{"kind":"one","value":"017f22e2-79b0-7cc3-98c4-dc0c0c07398f"},{"kind":"many","value":[]},{"kind":"many","value":["0","9007199254740993","18446744073709551615"]}],"nested":{"flag":true},"note":""},
  {"flag":false,"small":0,"large":"0","text":"","id":"017f22e2-79b0-7cc3-98c4-dc0c0c07398f","call":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","at":"2026-12-24T10:00:00.007Z","bytes":"-_8","class":"not_retryable","type":[]},
];

/** The JSON the Core reads and writes for each of them. */
export const acceptedJson: ReadonlyArray<string> = [
  "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}",
  "{\"flag\":true,\"small\":65535,\"large\":\"18446744073709551615\",\"text\":\"é🏠 \\\"\\\\/\\b\\t\\n\\f\\r\\u0001\\u001f </script>\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"at\":\"9999-12-31T23:59:59.999Z\",\"bytes\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_w\",\"class\":\"unknown_outcome\",\"type\":[{\"kind\":\"nothing\"},{\"kind\":\"one\",\"value\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\"},{\"kind\":\"many\",\"value\":[]},{\"kind\":\"many\",\"value\":[\"0\",\"9007199254740993\",\"18446744073709551615\"]}],\"nested\":{\"flag\":true},\"note\":\"\"}",
  "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"2026-12-24T10:00:00.007Z\",\"bytes\":\"-_8\",\"class\":\"not_retryable\",\"type\":[]}",
];

/** JSON the Core refuses, by what is wrong with it. */
export const refusedJson: ReadonlyArray<readonly [string, string]> = [
  ["a field that is not declared", "{\"extra\":1,\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a field given twice", "{\"flag\":true,\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a field given twice, once escaped", "{\"fl\\u0061g\":true,\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["an undeclared field in a record of a record", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[],\"nested\":{\"flag\":true,\"extra\":1}}"],
  ["a field in another case", "{\"Flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a field that is missing", "{\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["null for a field that may be absent", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[],\"note\":null}"],
  ["null for a field that may not", "{\"flag\":null,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a truth value as text", "{\"flag\":\"false\",\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a truth value as a number", "{\"flag\":0,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number past its type", "{\"flag\":false,\"small\":65536,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a negative number", "{\"flag\":false,\"small\":-1,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["minus zero", "{\"flag\":false,\"small\":-0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number with a fraction", "{\"flag\":false,\"small\":1.0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number with an exponent", "{\"flag\":false,\"small\":1e1,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number as text", "{\"flag\":false,\"small\":\"0\",\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number JavaScript does not hold exactly", "{\"flag\":false,\"small\":9007199254740993,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number past 63 bits", "{\"flag\":false,\"small\":18446744073709551615,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a number past 64 bits", "{\"flag\":false,\"small\":18446744073709551616,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer as a number", "{\"flag\":false,\"small\":0,\"large\":0,\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer with a zero before it", "{\"flag\":false,\"small\":0,\"large\":\"01\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer with a sign", "{\"flag\":false,\"small\":0,\"large\":\"+1\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer below 0", "{\"flag\":false,\"small\":0,\"large\":\"-1\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer past its type", "{\"flag\":false,\"small\":0,\"large\":\"18446744073709551616\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer without digits", "{\"flag\":false,\"small\":0,\"large\":\"\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a 64-bit integer with a space", "{\"flag\":false,\"small\":0,\"large\":\" 1\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["text that is not NFC", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"é\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["half of a surrogate pair", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\\ud83c\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["an id in uppercase", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017F22E2-79B0-7CC3-98C4-DC0C0C07398F\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["an id of another version", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-4cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["the id of a call in uppercase", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485A-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["the id of a call of no version", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-005a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["the id of a call of another variant", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-1c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["an instant without its decimals", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["an instant in another zone", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"2026-12-24T10:00:00.000+01:00\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["a day that is not", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"2026-02-30T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["bytes with padding", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"AA==\",\"class\":\"retryable\",\"type\":[]}"],
  ["bytes in the other alphabet", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"+_8\",\"class\":\"retryable\",\"type\":[]}"],
  ["bytes with a digit too many", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"AAAAA\",\"class\":\"retryable\",\"type\":[]}"],
  ["bytes with bits left over", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"AB\",\"class\":\"retryable\",\"type\":[]}"],
  ["bytes with a line end", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"AAAA\\n\",\"class\":\"retryable\",\"type\":[]}"],
  ["a name outside its set", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"Retryable\",\"type\":[]}"],
  ["a member of a set by its index", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":0,\"type\":[]}"],
  ["a choice as a name alone", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[\"nothing\"]}"],
  ["a choice as the wire has it", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"one\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\"}]}"],
  ["a choice without a kind", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{}]}"],
  ["a choice of another kind", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"kind\":\"other\"}]}"],
  ["a choice without its value", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"kind\":\"one\"}]}"],
  ["a choice with a value too many", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"kind\":\"nothing\",\"value\":true}]}"],
  ["a choice with the value of another", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"kind\":\"one\",\"value\":[]}]}"],
  ["a choice with a member too many", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"kind\":\"nothing\",\"extra\":true}]}"],
  ["a choice with two kinds", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[{\"kind\":\"one\",\"kind\":\"nothing\"}]}"],
  ["an array in the place of a record", "[{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}]"],
  ["two texts", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]}"],
  ["half a text", "{\"flag\":false,\"small\":0,\"large\":\"0\",\"text\":\"\",\"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"0000-01-01T00:00:00.000Z\",\"bytes\":\"\",\"class\":\"retryable\",\"type\":[]"],
  ["nothing", ""],
];

const plain: Plain<Sample> = {"flag":false,"small":0,"large":"0","text":"","id":"017f22e2-79b0-7cc3-98c4-dc0c0c07398f","call":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","at":"0000-01-01T00:00:00.000Z","bytes":"","class":"retryable","type":[]};
const sample = plain as Sample;

/** Values that are not of the type: the compiler refuses each. */
export const illTyped: ReadonlyArray<Sample> = [
  // @ts-expect-error: an undeclared field
  { ...sample, extra: 1 },
  // @ts-expect-error: null for a field that may be absent
  { ...sample, note: null },
  // @ts-expect-error: undefined for a field that may be absent
  { ...sample, note: undefined },
  // @ts-expect-error: a 64-bit integer as a number
  { ...sample, large: 0 },
  // @ts-expect-error: a 64-bit integer as a bigint
  { ...sample, large: 0n },
  // @ts-expect-error: a number as text
  { ...sample, small: "0" },
  // @ts-expect-error: a name outside its set
  { ...sample, class: "maybe" },
  // @ts-expect-error: a choice as a name alone
  { ...sample, type: ["nothing"] },
  // @ts-expect-error: a choice without its value
  { ...sample, type: [{ kind: "one" }] },
  // @ts-expect-error: a choice with a value too many
  { ...sample, type: [{ kind: "nothing", value: true }] },
  // @ts-expect-error: a field that is missing
  { flag: true },
  // @ts-expect-error: any text for one form
  { ...sample, large: "0" },
  // @ts-expect-error: one form for another
  { ...sample, id: sample.large },
  // @ts-expect-error: the id of a call for that of a record
  { ...sample, id: sample.call },
];

export const change: Plain<Calls["change"]> = {"call_id":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","body":{"flag":true}};

/** What a route that changes something is not sent. */
export const notCalls: ReadonlyArray<Calls["change"]> = [
// @ts-expect-error: a body without a call id
  { body: { flag: true } },
// @ts-expect-error: a body alone
  { flag: true },
];

export const ids: ReadonlyArray<string> = [
  "017f22e2-79b0-7cc3-98c4-dc0c0c07398f",
];

export const notIds: ReadonlyArray<string> = [
  "",
  "017F22E2-79B0-7CC3-98C4-DC0C0C07398F",
  "017f22e279b07cc398c4dc0c0c07398f",
  "5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a",
  "017f22e2-79b0-7cc3-18c4-dc0c0c07398f",
  "017f22e2-79b0-7cc3-98c4-dc0c0c07398f\n",
];

export const notInstants: ReadonlyArray<string> = [
  "",
  "2026-12-24",
  "2026-12-24T10:00:00Z",
  "2026-12-24T10:00:00.000+00:00",
  "2026-02-30T00:00:00.000Z",
  "2026-12-24T24:00:00.000Z",
  "+010000-01-01T00:00:00.000Z",
  "-000001-01-01T00:00:00.000Z",
];

export const instants: ReadonlyArray<readonly [string, number]> = [
  ["0000-01-01T00:00:00.000Z", -62167219200000],
  ["9999-12-31T23:59:59.999Z", 253402300799999],
  ["2026-12-24T10:00:00.007Z", 1798106400007],
];

export const integers: ReadonlyArray<readonly [bigint, string]> = [
  [0n, "0"],
  [1n, "1"],
  [9007199254740991n, "9007199254740991"],
  [9007199254740993n, "9007199254740993"],
  [18446744073709551615n, "18446744073709551615"],
];

export const notUint64: ReadonlyArray<string> = [
  "",
  "01",
  "+1",
  "-1",
  " 1",
  "1 ",
  "0x1",
  "1n",
  "18446744073709551616",
];

export const byteStrings: ReadonlyArray<readonly [ReadonlyArray<number>, string]> = [
  [[], ""],
  [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255], "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_w"],
  [[251, 255], "-_8"],
];

export const notBase64Url: ReadonlyArray<string> = [
  "AA==",
  "+_8",
  "-/8",
  "A",
  "AAAAA",
  "AB",
  "AAF",
  "AAAA\n",
  " AAAA",
  "éé",
];

/** What a member confirms, as the Core encodes it, and what it says. */
export const stepUp = { request: "pGJpZFAHBwcHBwcHBwcHBwcHBwcHZmFjdGlvbmt0ZXN0YmVkLnNheWZtZW1iZXJQAX8i4nmwfMOYxNwMDAc5j2pwYXJhbWV0ZXJzWCChZHRleHR4GEl0IHNheXMgc29tZXRoaW5nIMOpbHNlLg" as Base64Url, action: "testbed.say", text: "It says something élse." };

/** Requests of a session, and the bytes that the Core has their device sign. */
export const signedRequests = [
  { session: "AAECAwQFBgcICQoLDA0ODw", counter: 1n, method: "GET", path: "/api/v1/session", body: "", bytes: "dmlsaWN1cy92MS9yZXEAAQIDBAUGBwgJCgsMDQ4PAAAAAAAAAAEAAAADR0VUAAAADy9hcGkvdjEvc2Vzc2lvbuOwxEKY_BwUmvv0yJlvuSQnrkHkZJuTTKSVmRt4UrhV" },
  { session: "AAECAwQFBgcICQoLDA0ODw", counter: 18446744073709551615n, method: "POST", path: "/api/v1/a?b=%C3%A9", body: "{\"a\":\"é\"}", bytes: "dmlsaWN1cy92MS9yZXEAAQIDBAUGBwgJCgsMDQ4P__________8AAAAEUE9TVAAAABIvYXBpL3YxL2E_Yj0lQzMlQTmzoJKmr0iAf6lIKy7hQBBVddqibVsks8DmCn4t7maDsQ" },
] as const;

/** The same of the opening of a session, and of the registration of a device. */
export const signedOpenings = {
  device: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f",
  nonce: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
  opening: "dmlsaWN1cy92MS9zZXNzaW9uAX8i4nmwfMOYxNwMDAc5jwkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJ",
  context: "context",
  key: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ",
  possession: "dmlsaWN1cy92MS9kZXZpY2UtcG9wAAAAB2NvbnRleHQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA",
} as const;

/** Pairing codes as they are typed, and the number that the Core has for a key in the pairing of each. */
export const pairings = [
  { typed: "012-3456-7890", digits: "01234567890", sent: "0123456", key: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ", number: "1956 6020 9520" },
  { typed: " 012 34567890 ", digits: "01234567890", sent: "0123456", key: "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU", number: "3750 5870 1170" },
  { typed: "999-9999-9999", digits: "99999999999", sent: "9999999", key: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ", number: "0778 0651 2978" },
  { typed: "000-0000-0000", digits: "00000000000", sent: "0000000", key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", number: "7331 5924 1886" },
] as const;

export const notPairingCodes: ReadonlyArray<string> = [
  "",
  "012-3456-789",
  "012-3456-78901",
  "O12-3456-7890",
  "012.3456.7890",
  "١12-3456-7890",
];
