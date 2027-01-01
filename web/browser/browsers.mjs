import { chmodSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chromium, firefox } from "playwright";

/** The versions of web/browser/Dockerfile. */
export const BROWSERS = [
  { name: "chrome-current", engine: chromium, version: "159.0.8154.112" },
  { name: "chrome-previous", engine: chromium, version: "158.0.8127.107" },
  { name: "firefox-current", engine: firefox, version: "162.0.2" },
  { name: "firefox-previous", engine: firefox, version: "161.0.1" },
];

/** The one that `BROWSER` names, or all of them (run.sh). */
export const CHOSEN = BROWSERS.filter(({ name }) => !process.env.BROWSER || name === process.env.BROWSER);

/** Starts the browser itself, and no build of Playwright. Chrome takes the certificate of the tests by its key. */
export function launch({ engine, name }) {
  return engine === chromium
    ? engine.launch({
        executablePath: `/browsers/${name}/chrome-linux64/chrome`,
        args: [`--ignore-certificate-errors-spki-list=${process.env.SPKI}`],
      })
    : engine.launch({ executablePath: pathOf(name), channel: "moz-firefox" });
}

const pathOf = (firefox) => `/browsers/${firefox}/firefox/firefox`;

/** The same, where a page may have the authenticators of `authenticator.mjs`. */
export function launchForPasskeys(browser) {
  if (browser.engine === chromium) {
    return launch(browser);
  }
  const executablePath = fileURLToPath(new URL("firefox.mjs", import.meta.url));
  chmodSync(executablePath, 0o755);
  return browser.engine.launch({
    executablePath,
    channel: "moz-firefox",
    env: { ...process.env, FIREFOX: pathOf(browser.name) },
    // An authenticator is one that Firefox itself plays, and not one on a USB port.
    firefoxUserPrefs: {
      // Without a lookup: the resolver of a container that has no network does not always answer.
      "network.dns.localDomains": process.env.NAME,
      "security.webauth.webauthn_enable_softtoken": true,
      "security.webauth.webauthn_enable_usbtoken": false,
    },
  });
}
