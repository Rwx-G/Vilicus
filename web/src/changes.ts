/**
 * What changed since a page read it (AD-56, D187; Story 7.8). A notice names records and has nothing of what is in them:
 * a page reads that again with `readAgain`, which is signed.
 *
 * One tab of a browser holds the stream of the session and passes the notices on to the others: a browser has few
 * connections to a host. It is a tab that somebody sees. One that is hidden lets go, so nothing hangs on a tab that is
 * closed or frozen, or on a phone that sleeps, and once it is seen again everything is read again. Without a stream, the
 * tab says every 30 seconds that everything may have changed.
 */
import { type Changed, routes } from "./api/client-api.generated.ts";
import { Events } from "./api/events.ts";
import { isChanged, openStream } from "./api/request.ts";

/** Is told what changed, for as long as somebody sees the page of a member who is signed in. */
export type Listener = (changed: Changed) => void;

/** The name of the lock of the tab that holds the stream, and of the channel to the others. */
const NAME = "vilicus-changes";
/** The time between two readings without a stream (AD-56). */
const POLL_MS = 30_000;
/**
 * The longest wait before another stream, and so before everything is read again. Each client waits for a time of its
 * own, so that they do not all come back at once after a restart. `[ASSUMPTION]`
 */
const SPREAD_MS = 5_000;
/** The time after which a stream without a first event is none: something on the way holds it back. `[ASSUMPTION]` */
const FIRST_MS = 10_000;
/** The time after which one that says nothing is lost. The Gateway gives a sign of life every 20 seconds. */
const SILENCE_MS = 50_000;
/** The time after which a tab that hears nothing of the one with the stream reads by itself. */
const UNHEARD_MS = 60_000;

const EVERYTHING: Changed = { everything: true, records: [] };

const listeners = new Set<Listener>();
const others = new BroadcastChannel(NAME);
let isSignedIn = false;
let following: AbortController | null = null;

/** Tells `listener` what changes from now on, until what this gives is called. */
export function whenChanged(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Says whether a member is signed in: there is no stream without one. */
export function followChanges(isOne: boolean): void {
  isSignedIn = isOne;
  settle();
}

addEventListener("visibilitychange", settle);

function settle(): void {
  if (!isSignedIn || document.hidden) {
    following?.abort();
    following = null;
  } else if (following === null) {
    following = new AbortController();
    void follow(following.signal);
  }
}

function tell(changed: Changed): void {
  for (const listener of listeners) {
    listener(changed);
  }
}

/** Tells every tab. */
function pass(changed: Changed): void {
  tell(changed);
  others.postMessage(changed);
}

/** Holds the stream, or listens to the tab that does until it lets go. */
async function follow(signal: AbortSignal): Promise<void> {
  const held = () => hold(signal);
  const wasFree = await navigator.locks.request(NAME, { ifAvailable: true }, async (lock) => {
    if (lock !== null) {
      await held();
    }
    return lock !== null;
  });
  if (wasFree || signal.aborted) {
    return;
  }
  // Whoever holds the stream began before this page was seen.
  tell(EVERYTHING);
  const isHolder = new AbortController();
  listen(AbortSignal.any([signal, isHolder.signal]));
  try {
    await navigator.locks.request(NAME, { signal }, () => {
      isHolder.abort();
      return held();
    });
  } catch {
    // The page is seen no more.
  }
}

/** Passes on what the tab with the stream says. */
function listen(signal: AbortSignal): void {
  let timer: number | undefined;
  const readAfter = (time: number): void => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      tell(EVERYTHING);
      readAfter(POLL_MS);
    }, time);
  };
  readAfter(UNHEARD_MS);
  signal.addEventListener("abort", () => {
    clearTimeout(timer);
  });
  others.addEventListener(
    "message",
    ({ data }: MessageEvent<unknown>) => {
      readAfter(UNHEARD_MS);
      if (isChanged(data)) {
        tell(data);
      }
    },
    { signal },
  );
}

/** Holds the stream, and reads now and then while there is none. */
async function hold(signal: AbortSignal): Promise<void> {
  let due: number | null = null;
  while (!signal.aborted) {
    const came = await readStream(signal);
    if (came === "ended") {
      // The first event of the next one has everything read again.
      due = null;
      await pause(Math.random() * SPREAD_MS, signal);
      continue;
    }
    // A session that is refused is over, which the page finds out as it reads.
    due ??= performance.now() + (came === "refused" ? 0 : Math.random() * POLL_MS);
    await pause(due - performance.now(), signal);
    if (!signal.aborted) {
      pass(EVERYTHING);
    }
    due = performance.now() + POLL_MS;
  }
}

/** Passes on what a stream says until it ends, and says what there was. */
async function readStream(signal: AbortSignal): Promise<"ended" | "refused" | "unavailable"> {
  const silence = new AbortController();
  let timer: number | undefined;
  const hear = (time: number): void => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      silence.abort();
    }, time);
  };
  let hasBegun = false;
  try {
    const opened = await openStream(routes.changes, AbortSignal.any([signal, silence.signal]));
    if (opened.kind !== "open") {
      return opened.kind;
    }
    hear(FIRST_MS);
    const [reader, events] = [opened.body.getReader(), new Events()];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      for (const data of events.endedBy(value)) {
        const changed: unknown = JSON.parse(data);
        if (!isChanged(changed)) {
          throw new RangeError("no notice");
        }
        hasBegun = true;
        pass(changed);
      }
      if (hasBegun) {
        hear(SILENCE_MS);
        // The others hear that there is a stream.
        others.postMessage(null);
      }
    }
  } catch {
    // It is lost, or nobody sees this page any more.
  } finally {
    clearTimeout(timer);
    silence.abort();
  }
  return hasBegun ? "ended" : "unavailable";
}

/** Waits for `time`, or until `signal`. */
function pause(time: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      resolve();
    }, time);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}
