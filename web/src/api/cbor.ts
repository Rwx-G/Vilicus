/**
 * Reads the canonical encoding of the Core (AD-13, D130), for the one place where the client has such bytes: what a
 * member confirms. Bytes that this does not read are shown to nobody and confirmed by nobody, so it takes less than
 * the Core does: each key of a map is a text. Nor does it look whether a text is in NFC: that depends on the Unicode
 * version of the browser, and changes nothing of what is shown.
 */

export type Cbor = bigint | string | boolean | null | Uint8Array | readonly Cbor[] | ReadonlyMap<string, Cbor>;

/** As `vilicus-proto` bounds it. */
const MAX_DEPTH = 32;

/** What `bytes` hold: one value in its one encoding, and nothing after it. */
export function decodeCbor(bytes: Uint8Array): Cbor {
  let next = 0;

  /** A count may say more than there is, up to what a number does not hold exactly: it ends here all the same. */
  const taken = (count: number): Uint8Array => {
    const from = next;
    if (count > bytes.length - from) {
      throw new RangeError("the bytes end too early");
    }
    next = from + count;
    return bytes.slice(from, next);
  };

  /** The number of a head, in as few bytes as it needs. */
  const numberOf = (short: number): bigint => {
    if (short < 24) {
      return BigInt(short);
    }
    if (short > 27) {
      throw new RangeError("a length that is not said");
    }
    const width = 2 ** (short - 24);
    let whole = 0n;
    for (const byte of taken(width)) {
      whole = whole * 256n + BigInt(byte);
    }
    if (whole < (width === 1 ? 24n : 2n ** BigInt(4 * width))) {
      throw new RangeError("a number in more bytes than it needs");
    }
    return whole;
  };

  const valueWithin = (depth: number): Cbor => {
    const [first = 0] = taken(1);
    const kind = first >> 5;
    if (kind === 7) {
      return simpleOf(first);
    }
    const whole = numberOf(first & 31);
    switch (kind) {
      case 0:
        return whole;
      case 1:
        if (whole >= 2n ** 63n) {
          throw new RangeError("an integer below the least one");
        }
        return -1n - whole;
      case 2:
        return taken(Number(whole));
      case 3:
        // It throws on what is no UTF-8, and keeps a byte order mark, which would be lost from what is shown.
        return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(taken(Number(whole)));
      case 4:
        return itemsWithin(depth, Number(whole));
      case 5:
        return fieldsWithin(depth, Number(whole));
      default:
        throw new RangeError("a tag");
    }
  };

  const itemsWithin = (depth: number, count: number): readonly Cbor[] => {
    if (depth === 0) {
      throw new RangeError("too deep");
    }
    const items: Cbor[] = [];
    for (let index = 0; index < count; index += 1) {
      items.push(valueWithin(depth - 1));
    }
    return items;
  };

  /** In the order of the encoded keys, so that none is there twice. */
  const fieldsWithin = (depth: number, count: number): ReadonlyMap<string, Cbor> => {
    if (depth === 0) {
      throw new RangeError("too deep");
    }
    const fields: [string, Cbor][] = [];
    let before = new Uint8Array();
    for (let index = 0; index < count; index += 1) {
      const from = next;
      const key = valueWithin(depth - 1);
      if (typeof key !== "string") {
        throw new RangeError("a key that is no text");
      }
      const encoded = bytes.slice(from, next);
      if (!isBefore(before, encoded)) {
        throw new RangeError("keys out of their order");
      }
      before = encoded;
      fields.push([key, valueWithin(depth - 1)]);
    }
    return new Map(fields);
  };

  const value = valueWithin(MAX_DEPTH);
  if (next !== bytes.length) {
    throw new RangeError("bytes after the value");
  }
  return value;
}

function simpleOf(first: number): boolean | null {
  switch (first) {
    case 0xf4:
      return false;
    case 0xf5:
      return true;
    case 0xf6:
      return null;
    default:
      throw new RangeError("a value that no record has");
  }
}

function isBefore(one: Uint8Array, other: Uint8Array): boolean {
  for (const [index, byte] of one.entries()) {
    const beside = other.at(index);
    if (byte !== beside) {
      return beside !== undefined && byte < beside;
    }
  }
  return one.length < other.length;
}

/** The fields of a record that has these and no other: a client that knows less than was asked shows none of it. */
export function fieldsOf<Key extends string>(record: Cbor, keys: readonly Key[]): (key: Key) => Cbor {
  if (!(record instanceof Map) || record.size !== keys.length || keys.some((key) => !record.has(key))) {
    throw new RangeError("not the fields of this record");
  }
  return (key) => record.get(key) as Cbor;
}

/**
 * A text of a record, which somebody may have written to mislead whoever reads it. It is no `string`, so that no text
 * of the catalogs takes it: `<vilicus-foreign-text>` shows it.
 */
export interface Foreign {
  readonly foreign: string;
}

export function textOf(value: Cbor): Foreign {
  if (typeof value !== "string") {
    throw new RangeError("not a text");
  }
  return { foreign: value };
}

export function bytesOf(value: Cbor): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new RangeError("not bytes");
  }
  return value;
}
