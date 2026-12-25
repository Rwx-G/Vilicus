#!/usr/bin/env node
// Firefox with virtual authenticators, for Playwright to launch in its place. Playwright drives a Firefox as Mozilla
// ships it over WebDriver BiDi, which has no command for them; Marionette has, and a Firefox takes one session. So
// this one makes the session over Marionette, gives it to Playwright as the one it asks for, and passes the commands
// of WebAuthn on for whoever connects to COMMANDS: one line of JSON for each, and one for its answer.
//
// FIREFOX is the path of Firefox. The arguments are those of Playwright.
import { spawn } from "node:child_process";
import net from "node:net";
import { createInterface } from "node:readline";
import { ws as WebSocket, wsServer as WebSocketServer } from "../node_modules/playwright-core/lib/utilsBundle.js";

const MARIONETTE = 2828;
const COMMANDS = 2829;

/** Sends commands to the Firefox that listens: each frame is its length, a colon and JSON. */
async function marionette() {
  let socket;
  while (socket === undefined) {
    socket = await new Promise((resolve) => {
      const tried = net.connect(MARIONETTE, "127.0.0.1", () => resolve(tried));
      tried.on("error", () => setTimeout(resolve, 50));
    });
  }
  const waiting = new Map();
  let received = Buffer.alloc(0);
  let sent = 0;
  const greeting = new Promise((resolve) => waiting.set(undefined, resolve));
  socket.on("data", (chunk) => {
    received = Buffer.concat([received, chunk]);
    for (let colon; (colon = received.indexOf(":")) > 0; ) {
      const end = colon + 1 + Number(received.subarray(0, colon));
      if (received.length < end) {
        return;
      }
      const message = JSON.parse(received.subarray(colon + 1, end));
      received = received.subarray(end);
      waiting.get(message[1])(message);
    }
  });
  await greeting;
  return async (name, parameters) => {
    sent += 1;
    const answer = new Promise((resolve) => waiting.set(sent, resolve));
    const frame = JSON.stringify([0, sent, name, parameters]);
    socket.write(`${Buffer.byteLength(frame)}:${frame}`);
    const [, , error, result] = await answer;
    return { error, result };
  };
}

const firefox = spawn(process.env.FIREFOX, ["-marionette", ...process.argv.slice(2)], { stdio: ["ignore", "inherit", "pipe"] });
firefox.on("exit", (code) => process.exit(code ?? 1));
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => firefox.kill(signal));
}
createInterface({ input: firefox.stderr }).on("line", async (line) => {
  if (!line.startsWith("WebDriver BiDi listening on ")) {
    process.stderr.write(`${line}\n`);
    return;
  }
  const command = await marionette();
  const capabilities = { webSocketUrl: true, acceptInsecureCerts: true, unhandledPromptBehavior: "ignore" };
  const { error, result } = await command("WebDriver:NewSession", capabilities);
  if (error) {
    throw new Error(JSON.stringify(error));
  }
  const server = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  server.on("connection", (playwright) => {
    const session = new WebSocket(result.capabilities.webSocketUrl);
    const early = [];
    session.on("open", () => early.splice(0).forEach((message) => session.send(message)));
    playwright.on("message", (data) => {
      const message = data.toString();
      const { id, method } = JSON.parse(message);
      if (method === "session.new") {
        playwright.send(JSON.stringify({ type: "success", id, result }));
      } else if (method === "browser.close") {
        // Firefox leaves that to Marionette in a session made there.
        playwright.send(JSON.stringify({ type: "success", id, result: {} }));
        firefox.kill();
      } else if (session.readyState === WebSocket.OPEN) {
        session.send(message);
      } else {
        early.push(message);
      }
    });
    session.on("message", (data) => playwright.send(data.toString()));
    session.on("close", () => playwright.close());
    playwright.on("close", () => session.close());
  });
  net
    .createServer((client) => {
      createInterface({ input: client }).on("line", async (asked) => {
        client.write(`${JSON.stringify(await command(...JSON.parse(asked)))}\n`);
      });
    })
    .listen(COMMANDS, "127.0.0.1", () => {
      process.stderr.write(`WebDriver BiDi listening on ws://127.0.0.1:${server.address().port}\n`);
    });
});
