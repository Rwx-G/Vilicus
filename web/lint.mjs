// Refuses the ways from a string to HTML or script in web/src (Story 7.3, AC3; AD-19), on the syntax tree of the
// TypeScript compiler. A name that comes together only as the program runs is not seen here: the browser refuses
// what it leads to, since the page enforces Trusted Types.
//
// Usage: node lint.mjs, in web/ with its packages installed
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  isCallExpression,
  isExportDeclaration,
  isImportDeclaration,
  isTaggedTemplateExpression,
  SyntaxKind,
} from "typescript/ast";
import { API } from "typescript/sync";

/** The packages the client imports from. A module of Lit beside `lit` itself is added here once it was read. */
const PACKAGES = ["lit"];

/** Refused wherever they stand: as a name, in a string or in the text of a template. */
const REFUSED = {
  "makes HTML of a string": [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "createContextualFragment",
    "parseFromString",
    "setHTML",
    "setHTMLUnsafe",
    "parseHTML",
    "parseHTMLUnsafe",
    "srcdoc",
    "writeln",
    "unsafeHTML",
    "unsafeSVG",
    "unsafeMathML",
    "unsafeStatic",
    "unsafeCSS",
  ],
  "makes script of a string": ["eval", "Function", "javascript"],
  "makes a Trusted Types policy, which is Lit's alone to make": ["trustedTypes", "createPolicy"],
  "keeps what any script of the page can read (FR-17)": ["localStorage", "sessionStorage"],
};
/** Refused as a name alone: in a text it is a word. */
const REFUSED_NAMES = { "makes HTML of a string": ["write"] };
/** Lit's templates are safe as templates: called as functions, they take any array that looks like one. */
const TEMPLATES = ["html", "svg", "mathml", "css"];

const byWord = (table) => new Map(Object.entries(table).flatMap(([why, words]) => words.map((word) => [word, why])));
const refused = byWord(REFUSED);
const refusedNames = byWord(REFUSED_NAMES);

/** `setTimeout`, or that of an object. */
const isTimer = (called) => ["setTimeout", "setInterval"].includes((called.name ?? called).text);
/** Not a string that would be run as script, as far as can be seen. */
const isFunction = (given) =>
  [
    SyntaxKind.ArrowFunction,
    SyntaxKind.FunctionExpression,
    SyntaxKind.Identifier,
    SyntaxKind.PropertyAccessExpression,
  ].includes(given?.kind);

/** What is refused in the module `path` that holds `source`: one line for each. */
export function violations(api, path, source) {
  const { sourceFile: file } = api.createSourceFile(path, source);
  const found = [];
  const refuse = (node, what) => {
    const line = source.slice(0, node.getStart(file)).split("\n").length;
    found.push(`${path}:${line}: ${what}`);
  };
  const visit = (node, parent) => {
    if (node.kind === SyntaxKind.Identifier || node.kind === SyntaxKind.PrivateIdentifier) {
      const why = refused.get(node.text) ?? refusedNames.get(node.text);
      if (why) {
        refuse(node, `${node.text} ${why}`);
      }
      const isImported = parent.kind === SyntaxKind.ImportSpecifier && parent.propertyName === undefined;
      const isTag = isTaggedTemplateExpression(parent) && parent.tag === node;
      if (TEMPLATES.includes(node.text) && !isImported && !isTag) {
        refuse(node, `${node.text} is used otherwise than as the tag of a template`);
      }
    } else if (typeof node.text === "string" && node.kind !== SyntaxKind.SourceFile) {
      for (const word of node.text.match(/[A-Za-z]+/g) ?? []) {
        if (refused.has(word)) {
          refuse(node, `${word} ${refused.get(word)}`);
        }
      }
      if (/<script|\son[a-z]+\s*=/i.test(node.text)) {
        refuse(node, "a template holds a script");
      }
    }
    if (isCallExpression(node) && isTimer(node.expression) && !isFunction(node.arguments[0])) {
      refuse(node, "a timer is given something else than a function written there or a name");
    }
    if (node.kind === SyntaxKind.ImportKeyword && parent.kind === SyntaxKind.CallExpression) {
      refuse(node, "a module is imported by a name that is not known here");
    }
    if ((isImportDeclaration(node) || isExportDeclaration(node)) && node.moduleSpecifier) {
      const from = node.moduleSpecifier.text;
      if (!from.startsWith("./") && !from.startsWith("../") && !PACKAGES.includes(from)) {
        refuse(node, `${from} is not a module the client may import`);
      }
    }
    node.forEachChild((child) => {
      visit(child, node);
    });
  };
  visit(file, file);
  return found;
}

/** The violations of every module of `directory`. */
export function violationsOf(directory) {
  const api = new API();
  try {
    const modules = readdirSync(directory, { recursive: true }).filter((path) => /\.[cm]?[jt]sx?$/.test(path));
    if (modules.length === 0) {
      throw new Error(`${directory} has no module`);
    }
    return modules.sort().flatMap((path) => {
      return violations(api, path, readFileSync(join(directory, path), "utf8"));
    });
  } finally {
    api.close();
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const found = violationsOf(fileURLToPath(new URL("src", import.meta.url)));
  for (const violation of found) {
    console.error(`web/src/${violation}`);
  }
  process.exitCode = found.length > 0 ? 1 : 0;
}
