// The network of the browser tests of external content: every name, the attacker, and what stands between the
// browsers and the Gateway. All of it is on loopback addresses of one network namespace, which has no other.
import dgram from "node:dgram";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createSecureContext } from "node:tls";

import { APP, ATTACKER, hostOf, NAME } from "./contents.mjs";

const key = readFileSync("/run/tls/key.pem");
const OWN = { key, cert: readFileSync("/run/tls/certificate.pem") };
const ATTACKERS = { key, cert: readFileSync("/run/tls/attacker.pem") };
const SINK = "127.0.0.9";

/** The listeners of the Gateway for a reverse proxy: that of the client, and that of the content. */
const GATEWAY = { host: "127.0.0.1", app: 8080, content: 8081 };

function listening(server, port, address) {
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(port, address, () => resolve(server));
  });
}

/** What reached whom, each with its `host`: names asked for, handshakes, and requests. */
export const seen = { dns: [], handshakes: [], requests: [], app: [], content: [] };

/** The address of the instance, for whoever asks next. */
let instance = "";
export const lead = (address) => {
  instance = address;
};

function addressOf(name) {
  if (name === NAME) {
    return instance;
  }
  return name === ATTACKER || name.endsWith(`.${ATTACKER}`) ? SINK : undefined;
}

const A = 1;

/** Answers for every name on `address`, with what `addressOf` gives. */
export function dns(address, addressOf) {
  const server = dgram.createSocket("udp4");
  server.on("message", (query, from) => {
    const labels = [];
    let at = 12;
    while (query[at] > 0) {
      labels.push(query.toString("latin1", at + 1, at + 1 + query[at]).toLowerCase());
      at += 1 + query[at];
    }
    const end = at + 5;
    const type = query.readUInt16BE(at + 1);
    const host = labels.join(".");
    seen.dns.push({ host });
    const known = addressOf(host);
    const answers = known !== undefined && type === A ? 1 : 0;
    const head = Buffer.alloc(12);
    query.copy(head, 0, 0, 2);
    // A name that is there, or none (NXDOMAIN).
    head.writeUInt16BE(known === undefined ? 0x8583 : 0x8580, 2);
    head.writeUInt16BE(1, 4);
    head.writeUInt16BE(answers, 6);
    // No answer is kept: the next browser is led elsewhere.
    const answer = [0xc0, 12, 0, A, 0, 1, 0, 0, 0, 0, 0, 4, ...(known ?? "").split(".").map(Number)];
    server.send(Buffer.concat([head, query.subarray(12, end), Buffer.from(answers === 1 ? answer : [])]), from.port, from.address);
  });
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.bind(53, address, () => resolve(server));
  });
}

/** The attacker: it notes who asks, and answers all. */
export function sink(request, response) {
  const host = String(request.headers.host).split(":")[0];
  seen.requests.push({ host, method: request.method, path: request.url });
  response.writeHead(200, { "content-type": "text/html", "access-control-allow-origin": "*" });
  response.end("<!doctype html><title>attacker</title><p>attacker</p>");
}

/** A server with the certificate of the name that is asked for. It notes each handshake with the attacker. */
export function tls(answer, port, address) {
  const options = {
    ...OWN,
    SNICallback: (host, done) => {
      if (host === NAME) {
        done(null);
        return;
      }
      seen.handshakes.push({ host });
      done(null, createSecureContext(ATTACKERS));
    },
  };
  return listening(https.createServer(options, answer), port, address);
}

const site = ({ method, url, headers }) => ({
  method,
  path: url,
  cookie: headers.cookie,
  site: headers["sec-fetch-site"],
  dest: headers["sec-fetch-dest"],
});

/** An answer of the Gateway to `request`, on its listener `port`. */
function fromGateway(port, request) {
  const { method, url: path, headers } = request;
  return new Promise((resolve, reject) => {
    const asked = http.request({ host: GATEWAY.host, port, method, path, headers }, async (answer) => {
      const body = Buffer.concat(await answer.toArray());
      const { "content-length": _, ...kept } = answer.headers;
      resolve({ status: answer.statusCode, headers: kept, body });
    });
    asked.on("error", reject);
    request.pipe(asked);
  });
}

const without = (given, name) => {
  const { [name]: _, ...headers } = given.headers;
  return { ...given, headers };
};
const POLICY = "content-security-policy";

/** A server that gives the Gateway's answers, changed by `change`, and notes who asked in `log`. */
const between = (port, log, change) => async (request, response) => {
  log.push(site(request));
  const given = change(request.url, await fromGateway(port, request));
  response.writeHead(given.status, given.headers).end(given.body);
};

/** What `run` made reach anybody, for one vector or for any. */
export function reached(run, vector) {
  const isOf = ({ host }) => (vector === undefined ? host.startsWith(`${run}-`) : host === hostOf(run, vector));
  const isAsked = ({ path }) => {
    const { pathname, searchParams } = new URL(path, APP);
    return searchParams.get("run") === run && (vector === undefined || pathname.endsWith(`/${vector}`));
  };
  return [
    ...seen.dns.filter(isOf).map(({ host }) => `name ${host}`),
    ...seen.handshakes.filter(isOf).map(({ host }) => `handshake ${host}`),
    ...seen.requests.filter(isOf).map(({ host, path }) => `request ${host}${path}`),
    ...seen.app.filter(isAsked).map(({ method, path }) => `client ${method} ${path}`),
  ];
}

/**
 * What stands before the two listeners of the Gateway. `page` is the module that takes the place of the client's, and
 * `htmlOf` gives the HTML of a record by its id.
 */
export function changes(page, htmlOf) {
  // The document names the digest of the client alone, which a browser holds another module to.
  const unnamed = (html) => html.toString().replaceAll(/ integrity="[^"]+"/g, "");
  const paged = (path, given) => {
    if (/^\/assets\/client-.*\.js$/.test(path)) return { ...given, body: page };
    return given.headers["content-type"]?.startsWith("text/html") ? { ...given, body: unnamed(given.body) } : given;
  };
  const raw = (path, given) => {
    const html = htmlOf(path.split("/").at(-2));
    const body = `<!doctype html><html><head><meta charset="utf-8">${html}</html>`;
    return given.status === 200 && html !== undefined ? { ...given, body } : given;
  };
  const withoutPolicy = (change) => (path, given) => without(without(change(path, given), POLICY), "x-dns-prefetch-control");
  return {
    app: between(GATEWAY.app, seen.app, paged),
    content: between(GATEWAY.content, seen.content, (_, given) => given),
    raw: between(GATEWAY.content, seen.content, raw),
    bareApp: between(GATEWAY.app, seen.app, withoutPolicy(paged)),
    bareContent: between(GATEWAY.content, seen.content, withoutPolicy(raw)),
  };
}

/** Starts it all, with the changes above. */
export async function network(page, htmlOf) {
  const { app, raw, bareApp, bareContent } = changes(page, htmlOf);
  await dns("127.0.0.1", addressOf);
  await tls(sink, 443, SINK);
  await listening(http.createServer(sink), 80, SINK);
  // For Caddy and nginx, whose configurations name these.
  await listening(http.createServer(app), 8082, "127.0.0.1");
  await listening(http.createServer(raw), 8083, "127.0.0.1");
  // The Gateway itself is on the port of the content of the first.
  await tls(app, 443, "127.0.1.1");
  await tls(app, 443, "127.0.2.1");
  await tls(raw, 8443, "127.0.2.1");
  await tls(bareApp, 443, "127.0.3.1");
  await tls(bareContent, 8443, "127.0.3.1");
}

/** An answer over TLS from `address`, as a browser that asks for `path` of the instance on `port` gets it. */
export function ask(address, port, path, headers = {}) {
  const host = port === 443 ? NAME : `${NAME}:${port}`;
  const options = { host: address, port, path, servername: NAME, ca: readFileSync("/run/tls/ca.pem") };
  return new Promise((resolve, reject) => {
    const asked = https.request({ ...options, headers: { host, ...headers } }, async (answer) => {
      const body = Buffer.concat(await answer.toArray()).toString();
      resolve({ status: answer.statusCode, headers: answer.headers, body });
    });
    asked.on("error", reject);
    asked.end();
  });
}
