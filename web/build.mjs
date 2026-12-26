// Bundles the web client into crates/vilicus-gateway/client/, which vilicus-gateway embeds (Story 7.3). What it writes is committed:
// web/check.sh builds it again and compares each byte, so cargo needs neither Node nor a network.
//
// Usage: node build.mjs <directory to write>, in web/ with its packages installed
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

import { languages } from "./src/language.ts";
import { pages } from "./src/pages.ts";
import { textIn } from "./src/text.ts";

const WEB = dirname(fileURLToPath(import.meta.url));
const TYPES = {
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
};
/**
 * Bundles `entries` as the client is. Nothing is minified here, so that a change of the client can be read in the
 * bundle; the modules of Lit are minified as they are published. web/test/bundle.test.mjs holds the result to its
 * sources.
 */
export async function bundle(entries) {
  const result = await build({
    absWorkingDir: WEB,
    entryPoints: entries,
    bundle: true,
    write: false,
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
  const paths = {
    icon: only(/icon-.*\.svg$/),
    styles: only(/\.css$/),
    script: only(/\.js$/),
  };
  // A browser keeps these for good. One that kept another under the same address, from whoever had the origin before,
  // runs nothing then.
  const digestOf = (path) => `sha384-${createHash("sha384").update(files.get(path.slice(1))).digest("base64")}`;
  const digests = { styles_digest: digestOf(paths.styles), script_digest: digestOf(paths.script) };
  const assets = [...files.keys()].sort();
  const template = readFileSync(join(WEB, "src/index.html"), "utf8");
  for (const language of languages) {
    const values = { ...paths, ...digests, language, name: textIn(language, "name"), loading: textIn(language, "page.loading") };
    const page = template.replaceAll(/\{\{(\w+)\}\}/g, (_, name) => {
      if (!Object.hasOwn(values, name) || /[&<>"]/.test(values[name])) {
        throw new Error(`index.html: ${name} has no value that can stand there`);
      }
      return values[name];
    });
    files.set(documentOf(language), Buffer.from(page));
  }
  files.set("files.rs", Buffer.from(table(assets)));
  return files;
}

const documentOf = (language) => `index.${language}.html`;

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
  const documents = languages.map((language) => {
    return `    (${quoted(language)}, include_str!(${quoted(documentOf(language))})),\n`;
  });
  return `// Written by web/build.mjs with the files beside it. Never edit it: bash web/check.sh --write writes it again.

/// The paths of the client's pages.
pub(crate) const PAGES: &[&str] = &${JSON.stringify(Object.keys(pages))};

/// The document of each page, by the language it is in. The first is for a browser that prefers none of them.
const DOCUMENTS: &[(&str, &str)] = &[
${documents.join("")}];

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
