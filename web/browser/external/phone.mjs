// The test on a real phone (Story 7.5, AC4; web/browser/external.sh --phone): the same network as that of the browser
// tests, on the one address of the host that the phone reaches. The phone asks this server for every name, so that
// a host its browser resolves is seen, and whoever holds it is told what to do by the page.
import { readFileSync } from "node:fs";
import http from "node:http";
import { networkInterfaces } from "node:os";

import { bundle } from "../../build.mjs";
import { ATTACKER, contents, NAME, nameOf, PASSIVE, passive, RUNS, singles } from "./contents.mjs";
import { changes, dns, reached, seen, sink, tls } from "./network.mjs";

const { PHONE_ADDRESS } = process.env;
const own = Object.values(networkInterfaces()).flat().find(({ family, internal }) => family === "IPv4" && !internal).address;

const ids = JSON.parse(readFileSync("/run/tls/ids.json", "utf8"));
const htmlOf = new Map(Object.entries(contents()).map(([name, html]) => [ids[name], html]));

const steps = ["product", "unsanitized"].flatMap((mode) => {
  const { run } = RUNS.find((one) => one.mode === mode);
  return [PASSIVE, ...singles.map(({ name }) => name)].map((vector) => ({ mode, run, vector, record: ids[nameOf(run, vector)] }));
});
const toldOf = ({ mode, vector }) => {
  const what = "Wait until the content shows, count to three";
  const isClicked = !["passive", "meta-refresh", "isolation"].includes(vector);
  return `${mode}, ${vector}. ${what}${isClicked ? ', tap "go" or "send" in it, if one is there, and count to three' : ""}. Then Next. Nothing may open.`;
};
const unsanitized = new Set(steps.filter(({ mode }) => mode === "unsanitized").map(({ record }) => record));

/** What is wrong with what the steps had anybody see. */
function judged() {
  const wrong = [];
  const noted = [];
  for (const { mode, run, vector, record } of steps) {
    const prefix = `${mode} ${vector}`;
    const asked = seen.content.find(({ path }) => path.endsWith(`/${record}`));
    if (asked?.cookie !== "session=phone" || asked.site !== "same-site") {
      wrong.push(`${prefix}: the frame was asked for as ${asked?.site} with ${asked?.cookie}`);
    }
    const each = vector === PASSIVE ? passive.map(({ name }) => name) : [vector];
    for (const one of each) {
      const by = reached(run, one);
      // Without the reader of the Gateway, a browser resolves some hosts and connects to them (known-findings.txt),
      // which is worth a note. A request is worse.
      const isKnown = mode === "unsanitized" && by.every((what) => /^(name|handshake) /.test(what));
      if (by.length > 0) {
        (isKnown ? noted : wrong).push(`${prefix}: ${by.join(", ")}`);
      }
    }
  }
  console.log(`noted, without the reader of the Gateway:\n${noted.join("\n")}`);
  return wrong;
}

const built = await bundle([{ in: "browser/external/phone.ts", out: "phone" }]);
const page = built.outputFiles.find((file) => file.path.endsWith(".js")).contents;
const { app, content, raw } = changes(page, (id) => htmlOf.get(id));

function client(request, response) {
  if (String(request.headers.host).split(":")[0].endsWith(ATTACKER)) {
    sink(request, response);
    return;
  }
  if (request.method === "POST" && request.url.startsWith("/phone/")) {
    const answer = (value) => response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(value));
    if (request.url === "/phone/begin") {
      Object.values(seen).forEach((log) => log.splice(0));
      answer(steps.map((step) => ({ record: step.record, say: toldOf(step) })));
      return;
    }
    setTimeout(() => {
      const wrong = judged();
      console.log(`${request.headers["user-agent"]}\n${wrong.length === 0 ? "PASS" : `FAIL\n${wrong.join("\n")}`}`);
      answer(wrong);
    }, 3000);
    return;
  }
  // The session of the client, as Story 7.6 gives it: it is what must not follow the content.
  response.setHeader("set-cookie", "session=phone; Path=/; Secure; HttpOnly; SameSite=Strict");
  app(request, response);
}

await dns(own, (name) => (name === NAME || name.endsWith(`.${ATTACKER}`) ? PHONE_ADDRESS : undefined));
await tls(client, 443, own);
await tls((request, response) => (unsanitized.has(request.url.split("/").at(-1)) ? raw : content)(request, response), 8443, own);
http
  .createServer((_, response) => {
    response.writeHead(200, { "content-type": "application/x-x509-ca-cert" }).end(readFileSync("/run/tls/ca.pem"));
  })
  .listen(8088, own);
console.log(`ready: the phone installs http://${PHONE_ADDRESS}:8088/ca.crt, then opens https://${NAME}/`);
