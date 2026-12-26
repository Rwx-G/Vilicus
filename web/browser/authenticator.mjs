// A virtual authenticator of each browser, with a member who is always there: over the DevTools protocol in Chrome,
// and through web/browser/firefox.mjs in Firefox, which has the same commands.
import { once } from "node:events";
import net from "node:net";
import { createInterface } from "node:readline";
import { chromium } from "playwright";

const AUTHENTICATOR = {
  protocol: "ctap2",
  transport: "internal",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
};

async function toFirefox(name, parameters) {
  const socket = net.connect(2829, "127.0.0.1");
  socket.write(`${JSON.stringify([`WebAuthn:${name}`, parameters])}\n`);
  const [line] = await once(createInterface({ input: socket }), "line");
  socket.end();
  const { error, result } = JSON.parse(line);
  if (error) {
    throw new Error(`${name}: ${JSON.stringify(error)}`);
  }
  return result;
}

/**
 * The authenticators of `page`. `plug` puts a new one in the place of the one there is, with no passkey, and
 * `verifies` says whether it knows its member from then on.
 */
export async function authenticators(engine, page) {
  let send = toFirefox;
  if (engine === chromium) {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    send = (name, parameters) => cdp.send(`WebAuthn.${name[0].toLowerCase()}${name.slice(1)}`, parameters);
  }
  let authenticatorId;
  const unplug = async () => {
    if (authenticatorId !== undefined) {
      await send("RemoveVirtualAuthenticator", { authenticatorId });
      authenticatorId = undefined;
    }
  };
  return {
    unplug,
    async plug() {
      await unplug();
      if (engine === chromium) {
        const options = { ...AUTHENTICATOR, automaticPresenceSimulation: true };
        ({ authenticatorId } = await send("AddVirtualAuthenticator", { options }));
      } else {
        ({ value: authenticatorId } = await send("AddVirtualAuthenticator", {
          ...AUTHENTICATOR,
          isUserConsenting: true,
        }));
      }
    },
    /**
     * The window of `other` has the passkeys that this one has now, as with a security key. What it gives has this one go
     * on where that one ended. Firefox has one set of authenticators for all its windows.
     */
    async shareWith(other) {
      if (engine !== chromium) {
        return async () => {};
      }
      const there = await other.context().newCDPSession(other);
      await there.send("WebAuthn.enable");
      const options = { ...AUTHENTICATOR, automaticPresenceSimulation: true };
      const { authenticatorId: copy } = await there.send("WebAuthn.addVirtualAuthenticator", { options });
      const { credentials } = await send("GetCredentials", { authenticatorId });
      for (const credential of credentials) {
        await there.send("WebAuthn.addCredential", { authenticatorId: copy, credential });
      }
      return async () => {
        const used = await there.send("WebAuthn.getCredentials", { authenticatorId: copy });
        for (const credential of used.credentials) {
          await send("RemoveCredential", { authenticatorId, credentialId: credential.credentialId });
          await send("AddCredential", { authenticatorId, credential });
        }
      };
    },
    verifies: (isUserVerified) => send("SetUserVerified", { authenticatorId, isUserVerified }),
    /** The passkeys it has, each with its key. */
    async passkeys() {
      const { credentials, value } = await send("GetCredentials", { authenticatorId });
      return credentials ?? value ?? [];
    },
    /** Has no other passkey than `passkey` from then on. */
    async holds(passkey) {
      await send(engine === chromium ? "ClearCredentials" : "RemoveAllCredentials", { authenticatorId });
      const added = engine === chromium ? { credential: passkey } : { credentials: passkey };
      await send("AddCredential", { authenticatorId, ...added });
    },
  };
}
