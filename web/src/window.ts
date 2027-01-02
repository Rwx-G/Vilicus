/** How long the data of a member stays unlocked: what they may choose, and what is left of it. */

/** The windows a member chooses from, in minutes: an hour, a half-day at work, a day at home, and the longest. */
const WINDOWS = [60, 240, 720, 1440] as const;

/** Those, and the one that the household proposes where it is none of them, from the shortest on. */
export function windowsBeside(proposed: number): ReadonlyArray<number> {
  const all = WINDOWS.some((minutes) => minutes === proposed) ? [...WINDOWS] : [...WINDOWS, proposed];
  return all.sort((one, other) => one - other);
}

/** What is left until `until` at the time `now`, in hours and minutes that have begun. `null` when it is over. */
export function leftUntil(until: number, now: number): { readonly hours: number; readonly minutes: number } | null {
  const minutes = Math.ceil((until - now) / 60_000);
  return minutes > 0 ? { hours: Math.trunc(minutes / 60), minutes: minutes % 60 } : null;
}

/** The time after `now` at which [`leftUntil`] says something else. */
export function nextChange(until: number, now: number): number {
  return (until - now) % 60_000 || 60_000;
}
