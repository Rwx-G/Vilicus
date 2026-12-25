/**
 * Server-sent events, as the Gateway writes them for a stream that is read with `fetch`: `EventSource` cannot send the
 * headers of a signed request. An event is one line of data and an empty line; a line that begins with a colon says
 * nothing.
 */

/** The most that is kept of an event that has not ended. The Gateway sends far less. */
const LONGEST = 64 * 1024;

const DATA = "data: ";

/** Takes the bytes of a stream as they come, in pieces of any length. */
export class Events {
  private readonly decoder = new TextDecoder("utf-8", { fatal: true });
  private rest = "";

  /** The data of the events that end in `bytes`. Throws when they are none that the Gateway writes. */
  endedBy(bytes: Uint8Array): string[] {
    const events = (this.rest + this.decoder.decode(bytes, { stream: true })).split("\n\n");
    this.rest = events.pop() ?? "";
    if (this.rest.length > LONGEST) {
      throw new RangeError("an event without an end");
    }
    return events
      .filter((one) => !one.startsWith(":"))
      .map((one) => {
        if (!one.startsWith(DATA) || one.includes("\n")) {
          throw new RangeError("no event of the Gateway");
        }
        return one.slice(DATA.length);
      });
  }
}
