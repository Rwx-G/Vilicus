/**
 * Ends every service worker of this origin. The client has none, so one that is there was left by somebody who had the
 * origin for a time, as a Gateway that was taken over (D190). It could answer for the Gateway from the next page on.
 */
export async function endWorkers(): Promise<void> {
  try {
    for (const left of await navigator.serviceWorker.getRegistrations()) {
      await left.unregister();
    }
  } catch {
    // This browser gives a page no workers, so it runs none for it.
  }
}
