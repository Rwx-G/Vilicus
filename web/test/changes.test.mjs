// Story 7.8: the times of the change stream, with a clock that the test moves. The streams, the locks and the channel
// between the tabs are the test's; what runs is the module of the client, once for each tab.
import assert from "node:assert/strict";
import { beforeEach, mock, test } from "node:test";

const [SECOND, POLL, FIRST, SILENCE, UNHEARD, SPREAD, NO_HEAD] = [1000, 30_000, 10_000, 50_000, 60_000, 5000, 300_000];

let now = 0;
let timers = [];
let random = 0.5;
let channels = [];
let queue = [];
let isHeld = false;

/** Lets everything run that waits for no timer. */
const settle = () => new Promise((resolve) => setImmediate(resolve));

/** Moves the clock, one timer after the other. */
async function pass(time) {
  const end = now + time;
  await settle();
  for (;;) {
    const [next] = timers.filter(({ at }) => at <= end).sort((one, other) => one.at - other.at);
    if (next === undefined) {
      break;
    }
    timers = timers.filter((one) => one !== next);
    now = Math.max(now, next.at);
    next.act();
    await settle();
  }
  now = end;
}

function lockIsFree() {
  isHeld = false;
  queue.shift()?.();
}

/** Web Locks for the one name there is. */
const locks = {
  async request(_, { ifAvailable = false, signal }, act) {
    if (isHeld && ifAvailable) {
      return act(null);
    }
    if (isHeld) {
      await new Promise((resolve, reject) => {
        queue.push(resolve);
        signal.addEventListener("abort", () => {
          queue = queue.filter((one) => one !== resolve);
          reject(signal.reason);
        });
      });
    }
    isHeld = true;
    try {
      return await act({});
    } finally {
      lockIsFree();
    }
  },
};

class Channel extends EventTarget {
  constructor() {
    super();
    channels.push(this);
  }
  postMessage(data) {
    for (const other of channels.filter((one) => one !== this)) {
      other.dispatchEvent(Object.assign(new Event("message"), { data }));
    }
  }
}

mock.method(performance, "now", () => now);
mock.method(Math, "random", () => random);
Object.assign(globalThis, {
  document: { hidden: false },
  addEventListener: () => {},
  BroadcastChannel: Channel,
  setTimeout: (act, time) => {
    const timer = { act, at: now + Math.max(time, 0) };
    timers.push(timer);
    return timer;
  },
  clearTimeout: (timer) => {
    timers = timers.filter((one) => one !== timer);
  },
});
Object.defineProperty(globalThis, "navigator", { value: { locks }, configurable: true });

const everything = { everything: true, records: [] };
const bytesOf = (text) => new TextEncoder().encode(text);

/**
 * A tab, which follows the changes until `leave`. `answers` says what each opening gives; the last goes on. `told` has
 * the times at which it was told that everything changed.
 */
let tabs = 0;
async function tab(...answers) {
  tabs += 1;
  const { follow, whenChanged } = await import(`../src/changes.ts?tab=${tabs}`);
  const [told, opened, streams, gone] = [[], [], [], new AbortController()];
  whenChanged((changed) => {
    assert.deepEqual(changed, everything);
    told.push(now);
  });
  const open = async (signal) => {
    opened.push(now);
    const answer = answers.length > 1 ? answers.shift() : answers[0];
    if (answer !== "open") {
      return { kind: answer };
    }
    let controller;
    const body = new ReadableStream({
      start: (own) => {
        controller = own;
      },
    });
    signal.addEventListener("abort", () => controller.error(signal.reason));
    streams.push({
      say: (text) => controller.enqueue(bytesOf(text)),
      begin: () => controller.enqueue(bytesOf(`data: ${JSON.stringify(everything)}\n\n`)),
      end: () => controller.close(),
    });
    return { kind: "open", body };
  };
  const done = follow(gone.signal, open);
  await settle();
  return {
    told,
    opened,
    stream: () => streams.at(-1),
    leave: async () => {
      gone.abort();
      await settle();
      await done;
    },
  };
}

beforeEach(() => {
  [now, timers, random, channels, queue, isHeld] = [0, [], 0.5, [], [], false];
});

test("without a stream a page reads every 30 seconds, and tries one each time", async () => {
  const one = await tab("unavailable");
  await pass(4 * POLL);
  assert.deepEqual(one.told, [POLL / 2, 1.5 * POLL, 2.5 * POLL, 3.5 * POLL]);
  assert.deepEqual(one.opened, [0, ...one.told.slice(1)]);
  await one.leave();
  await pass(4 * POLL);
  assert.equal(one.told.length, 4, "a page that nobody sees reads nothing");
  const early = await tab("unavailable");
  await pass(SECOND);
  await early.leave();
  assert.deepEqual(early.told, []);
});

test("a session that is refused is read at once, and then as seldom", async () => {
  const one = await tab("refused");
  await pass(POLL);
  assert.deepEqual(one.told, [0, POLL]);
  await one.leave();
});

test("a stream whose first event does not come is none", async () => {
  const one = await tab("open");
  one.stream().say(":\n\n");
  await pass(FIRST + POLL / 2);
  assert.deepEqual(one.told, [FIRST + POLL / 2]);
  await pass(2 * POLL);
  assert.deepEqual(one.told, [0, 1, 2].map((count) => FIRST + POLL / 2 + count * POLL));
  await one.leave();
});

test("a stream that says nothing for 50 seconds is lost, and one that gives signs of life is not", async () => {
  const one = await tab("open");
  one.stream().begin();
  for (let count = 0; count < 5; count += 1) {
    await pass(SILENCE - SECOND);
    one.stream().say(":\n\n");
  }
  await pass(SILENCE - SECOND);
  assert.deepEqual([one.opened, one.told], [[0], [0]]);
  await pass(SECOND + SPREAD / 2);
  assert.deepEqual(one.opened, [0, 6 * SILENCE - 5 * SECOND + SPREAD / 2]);
  await one.leave();
});

test("after an end each client waits for a time of its own", async () => {
  for (const own of [0.1, 0.9]) {
    random = own;
    now = 0;
    const one = await tab("open");
    one.stream().begin();
    await pass(POLL);
    one.stream().end();
    await pass(SPREAD);
    assert.deepEqual(one.opened, [0, POLL + own * SPREAD]);
    await one.leave();
  }
});

test("streams that end soon have a page read every 30 seconds, and one that lasts ends that", async () => {
  const one = await tab("open");
  const endSoon = async () => {
    one.stream().begin();
    await pass(SECOND);
    one.stream().end();
    await settle();
  };
  await endSoon();
  // The first may be a restart.
  await pass(SPREAD / 2);
  const second = SECOND + SPREAD / 2;
  assert.deepEqual(one.opened, [0, second]);
  for (let count = 1; count < 4; count += 1) {
    await endSoon();
    await pass(POLL - SECOND);
    assert.equal(one.opened.at(-1), second + count * POLL);
  }
  assert.deepEqual(one.told, one.opened.slice(0, -1));
  one.stream().begin();
  await pass(POLL);
  one.stream().end();
  await pass(SPREAD / 2);
  const recovered = second + 4 * POLL + SPREAD / 2;
  assert.equal(one.opened.at(-1), recovered);
  await endSoon();
  await pass(SPREAD / 2);
  assert.equal(one.opened.at(-1), recovered + SECOND + SPREAD / 2, "a restart again");
  await one.leave();
});

test("after an opening without a head there is no other for minutes, and the readings go on", async () => {
  const one = await tab("no_head", "open");
  await pass(NO_HEAD - SECOND);
  assert.deepEqual(one.opened, [0]);
  assert.deepEqual(one.told, Array.from({ length: 10 }, (_, count) => (count + 0.5) * POLL));
  await pass(POLL);
  assert.deepEqual(one.opened, [0, 10.5 * POLL]);
  await one.leave();
});

test("a tab beside the one with the stream opens none, and reads by itself once it hears nothing", async () => {
  const holder = await tab("open");
  holder.stream().begin();
  await pass(SECOND);
  const beside = await tab("open");
  assert.deepEqual([beside.told, beside.opened], [[SECOND], []]);
  // A sign of life is one of the holder too.
  await pass(UNHEARD - SECOND * 20);
  const heard = now;
  holder.stream().say(":\n\n");
  await settle();
  // The timer of the holder stands still from here, as in a tab that the browser froze.
  const count = timers.length;
  timers = timers.filter(({ at }) => at !== heard + SILENCE);
  assert.equal(timers.length, count - 1);
  await pass(UNHEARD + POLL);
  assert.deepEqual(beside.told, [SECOND, heard + UNHEARD, heard + UNHEARD + POLL]);

  // Once it holds the stream itself it listens to nobody.
  await holder.leave();
  assert.equal(beside.opened.length, 1);
  const told = beside.told.length;
  beside.stream().begin();
  await settle();
  assert.equal(beside.told.length, told + 1);
  channels[0].postMessage(everything);
  await settle();
  assert.equal(beside.told.length, told + 1);
  for (const _ of [1, 2, 3]) {
    await pass(SILENCE - SECOND);
    beside.stream().say(":\n\n");
  }
  assert.equal(beside.told.length, told + 1);
  await beside.leave();
});
