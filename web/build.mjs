// Bundles the web client into crates/vilicus-gateway/client/, which vilicus-gateway embeds (Story 7.3). What it writes is committed:
// web/check.sh builds it again and compares each byte, so cargo needs neither Node nor a network.
//
// Usage: node build.mjs <directory to write>, in web/ with its packages installed
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

import { pages } from "./src/pages.ts";
import { text } from "./src/text.ts";

const WEB = dirname(fileURLToPath(import.meta.url));
const TYPES = {
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
};
/** What may be in the bundle: the client, the logo and Lit. A test or another package would be refused. */
const BUNDLED = /^(src\/|\.\.\/doc\/assets\/|node_modules\/(lit|lit-html|lit-element|@lit\/reactive-element)\/)/;

/** Bundles `entries` as the client is. Nothing is minified, so that a change of the bundle can be read. */
export async function bundle(entries) {
  const result = await build({
    absWorkingDir: WEB,
    entryPoints: entries,
    bundle: true,
    write: false,
    metafile: true,
    format: "esm",
    target: "esnext",
    legalComments: "inline",
    charset: "utf8",
    outdir: "/",
    publicPath: "/",
    entryNames: "assets/[name]-[hash]",
    assetNames: "assets/[name]-[hash]",
    loader: { ".svg": "file" },
    logLevel: "warning",
  });
  if (result.warnings.length > 0) {
    throw new Error("the bundle has warnings");
  }
  return result;
}

const ENTRIES = [
  { in: "src/main.ts", out: "client" },
  { in: "src/client.css", out: "client" },
  { in: "../doc/assets/icon.svg", out: "icon" },
];

/** The files of the client, by their path in that directory. */
export async function client(entries = ENTRIES) {
  const result = await bundle(entries);
  const others = Object.keys(result.metafile.inputs).filter((path) => !BUNDLED.test(path));
  if (others.length > 0) {
    throw new Error(`the bundle has what is not the client: ${others.join(", ")}`);
  }
  const files = new Map();
  for (const { path, contents } of result.outputFiles) {
    // Git on Windows may leave a file with line ends that no other checkout has, and the bundle would be another.
    if (contents.includes(0x0d)) {
      throw new Error(`${basename(path)} has a carriage return: check its sources out again`);
    }
    files.set(`assets/${basename(path)}`, contents);
  }
  // An image that is an entry gets a module of its own, which only says its path.
  for (const path of [...files.keys()].filter((path) => /^assets\/icon-.*\.js$/.test(path))) {
    files.delete(path);
  }
  const only = (pattern) => {
    const found = [...files.keys()].filter((path) => pattern.test(path));
    if (found.length !== 1) {
      throw new Error(`${pattern} is ${found.length} files`);
    }
    return `/${found[0]}`;
  };
  const values = {
    name: text("name"),
    needs_script: text("page.needs_script"),
    icon: only(/icon-.*\.svg$/),
    styles: only(/\.css$/),
    script: only(/\.js$/),
    // For the Gateway, which makes one for each answer.
    nonce: "{{nonce}}",
  };
  const template = readFileSync(join(WEB, "src/index.html"), "utf8");
  const page = template.replaceAll(/\{\{(\w+)\}\}/g, (_, name) => {
    if (!Object.hasOwn(values, name) || /[&<>"]/.test(values[name])) {
      throw new Error(`index.html: ${name} has no value that can stand there`);
    }
    return values[name];
  });
  const assets = [...files.keys()].sort();
  files.set("index.html", Buffer.from(page));
  files.set("files.rs", Buffer.from(table(assets)));
  return files;
}

/** The table vilicus-gateway includes. */
function table(assets) {
  const quoted = JSON.stringify;
  const rows = assets.map((path) => {
    const type = TYPES[path.slice(path.lastIndexOf("."))];
    if (type === undefined) {
      throw new Error(`${path} has no content type`);
    }
    return `    Asset {
        path: ${quoted(`/${path}`)},
        content_type: ${quoted(type)},
        bytes: include_bytes!(${quoted(path)}),
    },
`;
  });
  return `// Written by web/build.mjs with the files beside it. Never edit it: bash web/check.sh --write writes it again.

/// The paths of the client's pages.
pub(crate) const PAGES: &[&str] = &${JSON.stringify(Object.keys(pages))};

/// The document of each page.
const DOCUMENT: &str = include_str!("index.html");

/// What the document asks for.
pub(crate) const ASSETS: &[Asset] = &[
${rows.join("")}];
`;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [to] = process.argv.slice(2);
  if (!to) {
    throw new Error("usage: node build.mjs <directory to write>");
  }
  for (const [path, contents] of await client()) {
    mkdirSync(dirname(join(to, path)), { recursive: true });
    writeFileSync(join(to, path), contents);
  }
}
