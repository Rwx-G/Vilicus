// What a script is made of, counted, to hold the bundle to its sources without the word of the bundler (Story 7.3,
// D180): the files are those the imports lead to, as the TypeScript compiler reads them. What a changed bundle would
// need to reach something else, a global, a member or a text, shows here, and so does a part of the client that was
// taken out. The same words in another order do not, nor what is no word, such as an operator.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { SyntaxKind } from "typescript/ast";

import { isType } from "./lint.mjs";

const PACKAGES = "node_modules";

/** The file that `from` names in the module `importer`, as a browser build of a package has it. */
function resolved(importer, from) {
  if (from.startsWith(".")) {
    return join(dirname(importer), from);
  }
  const [, name, rest] = /^((?:@[^/]+\/)?[^/]+)(.*)$/.exec(from);
  let target = JSON.parse(readFileSync(join(PACKAGES, name, "package.json"), "utf8")).exports[`.${rest}`];
  while (typeof target === "object") {
    target = target[Object.keys(target).find((condition) => ["browser", "import", "default"].includes(condition))];
  }
  return join(PACKAGES, name, target);
}

/** The files that `entry` leads to by its imports, itself among them. */
export function filesFrom(api, entry) {
  const files = new Set();
  const follow = (path) => {
    if (files.has(path)) {
      return;
    }
    files.add(path);
    if (!/\.[jt]s$/.test(path)) {
      return;
    }
    const { sourceFile } = api.createSourceFile(path, readFileSync(path, "utf8"));
    sourceFile.forEachChild(({ moduleSpecifier, importClause }) => {
      if (moduleSpecifier && importClause?.phaseModifier !== SyntaxKind.TypeKeyword) {
        follow(resolved(path, moduleSpecifier.text));
      }
    });
  };
  follow(entry);
  return [...files];
}

/** What a bundler leaves out: an import, and what is only declared, as an abstract member of a class is. */
const isErased = ({ kind, modifiers }) => {
  const has = (word) => modifiers?.some((modifier) => modifier.kind === word) ?? false;
  const isMember = kind === SyntaxKind.PropertyDeclaration || kind === SyntaxKind.MethodDeclaration;
  return (
    kind === SyntaxKind.ImportDeclaration || has(SyntaxKind.DeclareKeyword) || (isMember && has(SyntaxKind.AbstractKeyword))
  );
};

/** How often each name, text and number is in `source`. A bundler gives a name that is taken a number at its end. */
export function wordsOf(api, path, source, into = new Map()) {
  const { sourceFile } = api.createSourceFile(path, source);
  const count = (word) => into.set(word, (into.get(word) ?? 0) + 1);
  const visit = (node) => {
    if (isType(node) || isErased(node)) {
      return;
    }
    if (node.kind === SyntaxKind.Identifier || node.kind === SyntaxKind.PrivateIdentifier) {
      count(`name ${node.text.replace(/\d+$/, "")}`);
    } else if (typeof node.text === "string") {
      count(`text ${node.text}`);
    }
    node.forEachChild(visit);
  };
  sourceFile.forEachChild(visit);
  return into;
}

/**
 * The sources of `paths` by their path, each without what is declared at its top and that no other part of them names:
 * a bundler leaves that out, and what only it named.
 */
export function usedOf(api, paths) {
  const parts = paths.flatMap((path) => {
    const source = readFileSync(path, "utf8");
    const found = [];
    api.createSourceFile(path, source).sourceFile.forEachChild((node) => {
      const declared = node.kind === SyntaxKind.VariableStatement ? node.declarationList.declarations : [node];
      const canGo = [SyntaxKind.VariableStatement, SyntaxKind.FunctionDeclaration].includes(node.kind);
      const names = canGo ? declared.map(({ name }) => `name ${name.text.replace(/\d+$/, "")}`) : [];
      const text = source.slice(node.pos, node.end);
      found.push({ path, text, names, words: wordsOf(api, path, text) });
    });
    return found;
  });
  let used = parts;
  for (let before; before !== used.length; ) {
    before = used.length;
    used = used.filter((part) => {
      const isNamed = (name) => used.some((other) => other !== part && other.words.has(name));
      return part.names.length === 0 || part.names.some(isNamed);
    });
  }
  return new Map(paths.map((path) => [path, used.filter((part) => part.path === path).map(({ text }) => text).join("")]));
}

/** What `bundled` has more often than `sources`. A name of one letter is a local one the bundler may give. */
export function moreThan(sources, bundled) {
  const isLocal = (word) => /^name _?[A-Za-z]$/.test(word);
  return [...bundled].filter(([word, count]) => !isLocal(word) && count > (sources.get(word) ?? 0)).map(([word]) => word);
}
