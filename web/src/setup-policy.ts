/** How often the page looks, and how long it waits in between. `[ASSUMPTION]`. */
const LOOKS = 10;
const LOOK_MS = 500;

/**
 * Whether the Gateway now gives a page that may ask the instance under the name `host`. It learns of a name soon after it was
 * chosen, and the policy of a page that is there already does not change: that one is loaded again.
 */
export async function isAskingAllowed(host: string): Promise<boolean> {
  for (let look = 0; look < LOOKS; look += 1) {
    if (await isInPolicy(` https://${host};`)) {
      return true;
    }
    await new Promise<void>((resolve) => {
      setTimeout(() => {
        resolve();
      }, LOOK_MS);
    });
  }
  return false;
}

async function isInPolicy(source: string): Promise<boolean> {
  try {
    const page = await fetch("/", { cache: "no-store" });
    return page.headers.get("content-security-policy")?.includes(source) ?? false;
  } catch {
    return false;
  }
}
