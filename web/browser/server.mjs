// The origins of the browser tests. The real Gateway serves each document, header and file; what is put in its
// place here is only what a test names.
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";

const TLS = { key: readFileSync("/run/tls/key.pem"), cert: readFileSync("/run/tls/certificate.pem") };

function listen(port, answer) {
  const server = https.createServer(TLS, answer);
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}

/** The answer of the Gateway to `request` without its body, through its listener for a reverse proxy. */
function fromGateway(request) {
  // It would wait for a body of that length, and close the connection, which the next request may have begun to use.
  const { "content-length": _, ...headers } = request.headers;
  const { method, url: path } = request;
  return new Promise((resolve, reject) => {
    const asked = http.request({ host: "127.0.0.1", port: 8080, method, path, headers }, async (answer) => {
      const body = Buffer.concat(await answer.toArray());
      resolve({ status: answer.statusCode, headers: answer.headers, body });
    });
    asked.on("error", reject);
    asked.end();
  });
}

/**
 * The Gateway behind a proxy on `port`. `change` takes the path, the answer and the request, whose body
 * nobody read, and may give another answer, or `null` for none.
 */
export function proxy(port, change) {
  return listen(port, async (request, response) => {
    const given = await change(request.url, await fromGateway(request), request);
    if (given === null) {
      request.socket.destroy();
      return;
    }
    const { "content-length": _, ...headers } = given.headers;
    response.writeHead(given.status, headers).end(given.body);
  });
}

const EMPTY = { type: "text/html", body: "" };

/** An origin that notes the path of each request, and serves `files` by their paths. */
export async function witness(port, files = {}) {
  const seen = [];
  const server = await listen(port, (request, response) => {
    seen.push(request.url);
    const { type, body, headers } = files[request.url] ?? EMPTY;
    response.writeHead(200, { "content-type": type, ...headers }).end(body);
  });
  // A WebSocket: noted, and never opened.
  server.on("upgrade", (request, socket) => {
    seen.push(request.url);
    socket.destroy();
  });
  return { seen, server };
}
