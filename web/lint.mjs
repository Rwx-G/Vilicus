// Says what web/src may use of the platform and of Lit, and refuses the rest (Story 7.3, AC3; AD-19, D180), on the
// syntax tree of the TypeScript compiler. No way from a string to HTML or script is among it, nor a store that a
// script of the page could read. What a new part of the client needs is added here, once somebody read what it does.
//
// Held here alone: a template of Lit is written as a template. One made by hand would have its text passed through
// Lit's own Trusted Types policy, so the browser would not refuse it. Stores and cookies: no policy covers them.
//
// Not seen here: what a text holds that is put together as the program runs, such as an address, and a name of the
// platform that the declarations of this compiler do not have. There the policy of the page is what is left: it
// refuses script and HTML made of a string, and does not refuse going to another address.
//
// Usage: node lint.mjs, in web/ with its packages installed
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, posix } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { NodeFlags, SyntaxKind } from "typescript/ast";
import { API } from "typescript/sync";

/** What the client may use. An entry that nothing uses is refused too. */
export const ALLOWED = {
  /** Names of `lit`, the one package it imports from. */
  lit: [
    "css", "html", "LitElement", "nothing", "PropertyValues", "TemplateResult",
  ],
  /** Names that no module of the client declares. */
  globals: [
    "AbortSignal", "addEventListener", "Array", "BigInt", "clearTimeout", "crypto", "customElements", "Date",
    "document", "fetch", "history", "HTMLAnchorElement", "location", "Object", "RangeError",
    "removeEventListener", "setTimeout", "Uint8Array", "URL",
  ],
  /** Members that the platform has on any of its objects: whose member one is, is not known here. */
  members: [
    "activeElement", "address", "altKey", "button", "canParse", "code", "composedPath", "ctrlKey", "define",
    "error", "every", "find", "focus", "fromBase64", "has", "hasOwn", "hidden", "host", "hostname", "href",
    "instance", "isArray", "isConnected", "join", "json", "kind", "length", "links", "map", "metaKey", "method", "next",
    "ok", "origin", "page", "password", "path", "pathname", "port", "preventDefault", "push", "pushState",
    "querySelector", "randomUUID", "shadowRoot", "shiftKey", "startsWith", "target", "test", "timeout", "title",
    "toBase64", "toISOString", "toString", "username",
  ],
  /** In a template of Lit. */
  elements: [
    "a", "bdi", "button", "code", "div", "h1", "h2", "header", "iframe", "img", "li", "main", "ol", "p",
    "picture", "source", "strong",
  ],
  attributes: [
    "@click", "alt", "class", "dir", "height", "href", "media", "role", "sandbox", "src", "srcset", "tabindex",
    "title", "type", "width",
  ],
};

/** Lit's templates are safe as templates: called as functions, they take any array that looks like one. */
const TAGS = ["html", "svg", "mathml", "css"];
const TIMERS = ["setTimeout", "setInterval"];

const DECLARATIONS = new Set([
  SyntaxKind.VariableDeclaration,
  SyntaxKind.Parameter,
  SyntaxKind.BindingElement,
  SyntaxKind.FunctionDeclaration,
  SyntaxKind.FunctionExpression,
  SyntaxKind.ClassDeclaration,
  SyntaxKind.ClassExpression,
  SyntaxKind.ImportClause,
  SyntaxKind.ImportSpecifier,
  SyntaxKind.NamespaceImport,
]);
const KEYED = new Set([
  SyntaxKind.PropertyAssignment,
  SyntaxKind.PropertyDeclaration,
  SyntaxKind.MethodDeclaration,
  SyntaxKind.GetAccessor,
  SyntaxKind.SetAccessor,
]);
const TEXTS = new Set([
  SyntaxKind.StringLiteral,
  SyntaxKind.NoSubstitutionTemplateLiteral,
  SyntaxKind.TemplateHead,
  SyntaxKind.TemplateMiddle,
  SyntaxKind.TemplateTail,
]);
export const isType = ({ kind }) =>
  (kind >= SyntaxKind.FirstTypeNode && kind <= SyntaxKind.LastTypeNode) ||
  kind === SyntaxKind.InterfaceDeclaration ||
  kind === SyntaxKind.TypeAliasDeclaration ||
  kind === SyntaxKind.TypeParameter;
/** `declare const`: it says that a name is there, and makes none. */
const isAmbient = ({ kind, modifiers }) =>
  kind !== SyntaxKind.PropertyDeclaration &&
  (modifiers?.some((modifier) => modifier.kind === SyntaxKind.DeclareKeyword) ?? false);
const isName = ({ kind }) => kind === SyntaxKind.Identifier;
const isWholeText = ({ kind }) =>
  kind === SyntaxKind.StringLiteral || kind === SyntaxKind.NoSubstitutionTemplateLiteral;

/** Every member, and every global name, that the declarations of the compiler give the language and the browser. */
export const { platformMembers, platformGlobals } = (() => {
  const compiler = createRequire(createRequire(import.meta.url).resolve("typescript/package.json"));
  const lib = join(dirname(compiler.resolve(`@typescript/typescript-${process.platform}-${process.arch}/package.json`)), "lib");
  const members = new Set();
  const globals = new Set();
  for (const name of readdirSync(lib).filter((name) => /^lib\.(es|dom).*\.d\.ts$/.test(name))) {
    const member = /^\s+(?:(?:readonly|get|set) )*(?:"([^"\n]+)"|([\w$]+))\??\s*[(:<]/gm;
    const declarations = readFileSync(join(lib, name), "utf8");
    for (const [, quoted, plain] of declarations.matchAll(member)) {
      members.add(quoted ?? plain);
    }
    for (const [, global] of declarations.matchAll(/^declare (?:var|let|const|function|class|namespace) ([\w$]+)/gm)) {
      globals.add(global);
    }
  }
  return { platformMembers: members, platformGlobals: globals };
})();

/**
 * What is refused in the module `path` of web/src that holds `source`: one line for each. What it uses of `allowed` is added
 * to `used`.
 */
export function violations(api, path, source, allowed = ALLOWED, used = new Set()) {
  const { sourceFile: file } = api.createSourceFile(path, source);
  const found = [];
  const refuse = (node, what) => {
    const line = source.slice(0, node.getStart(file)).split("\n").length;
    found.push(`${path}:${line}: ${what}`);
  };
  const take = (node, table, name, what) => {
    if (allowed[table].includes(name)) {
      used.add(`${table} ${name}`);
    } else {
      refuse(node, `${name} is no ${what} the client may use (web/lint.mjs)`);
    }
  };

  /** The names the module declares, and how often. Where in the module each is known is not looked at. */
  const declared = new Map();
  /** The constant tables written in the module: their members may be looked up by a name that is not written out. */
  const tables = new Set();
  const gather = (node) => {
    if (isAmbient(node)) {
      return;
    }
    if (DECLARATIONS.has(node.kind) && node.name && isName(node.name)) {
      const name = node.name.text;
      declared.set(name, (declared.get(name) ?? 0) + 1);
      if (platformGlobals.has(name)) {
        refuse(node, `${name} is a global name, which the module may not give to something of its own`);
      }
    }
    if (node.kind === SyntaxKind.VariableStatement && node.declarationList.flags & NodeFlags.Const) {
      for (const { name, initializer } of node.declarationList.declarations) {
        let value = initializer;
        while (value?.kind === SyntaxKind.AsExpression || value?.kind === SyntaxKind.SatisfiesExpression) {
          value = value.expression;
        }
        if (value?.kind === SyntaxKind.ObjectLiteralExpression && isName(name)) {
          tables.add(name.text);
        }
      }
    }
    node.forEachChild(gather);
  };
  file.forEachChild(gather);

  /** A name after a dot, in brackets or taken out of an object. */
  const member = (node, name) => {
    if (isOfLit(name)) {
      refuse(node, `${name} is Lit's own`);
    } else if (platformMembers.has(name)) {
      take(node, "members", name, "member of the platform");
    }
  };
  /** The name of something the module makes. */
  const key = (node) => {
    if (node.kind === SyntaxKind.ComputedPropertyName) {
      refuse(node, "a member has a name that is not written out");
    } else if (isOfLit(node.text) || node.text === "raw") {
      refuse(node, `${node.text} makes something Lit takes for a template`);
    }
  };
  const reference = (node, parent) => {
    const name = node.text;
    if (TAGS.includes(name) && !(parent.kind === SyntaxKind.TaggedTemplateExpression && parent.tag === node)) {
      refuse(node, `${name} is used otherwise than as the tag of a template`);
    }
    if (TIMERS.includes(name) && !(parent.kind === SyntaxKind.CallExpression && parent.expression === node)) {
      refuse(node, `${name} is used otherwise than by a call`);
    }
    if (!declared.has(name) && name !== "undefined") {
      take(node, "globals", name, "global name");
    }
  };

  const identifier = (node, parent) => {
    if (parent.kind === SyntaxKind.PropertyAccessExpression && parent.name === node) {
      member(node, node.text);
    } else if (parent.kind === SyntaxKind.BindingElement && parent.initializer !== node) {
      if (parent.propertyName ? parent.propertyName === node : parent.isOfObject) {
        member(node, node.text);
      }
    } else if (parent.kind === SyntaxKind.ShorthandPropertyAssignment) {
      key(node);
      reference(node, parent);
    } else if (KEYED.has(parent.kind) && parent.name === node) {
      key(node);
    } else if (parent.kind === SyntaxKind.ImportSpecifier || parent.kind === SyntaxKind.MetaProperty) {
      return;
    } else if (!(DECLARATIONS.has(parent.kind) && parent.name === node)) {
      reference(node, parent);
    }
  };

  const importFrom = (node) => {
    const from = node.moduleSpecifier.text;
    if (from.startsWith("./") || from.startsWith("../")) {
      const target = posix.join(posix.dirname(path.replaceAll("\\", "/")), from);
      if (target.startsWith("../") && !/^\.\.\/\.\.\/doc\/assets\/[\w-]+\.svg$/.test(target)) {
        refuse(node, `${from} is neither a module of web/src nor an image of doc/assets`);
      }
      return;
    }
    if (from !== "lit" || node.kind === SyntaxKind.ExportDeclaration) {
      refuse(node, `${from} is not a module the client may take this from`);
      return;
    }
    const bindings = node.importClause?.namedBindings;
    if (node.importClause?.name || bindings?.kind === SyntaxKind.NamespaceImport) {
      refuse(node, "Lit is imported otherwise than by the names of what is used");
      return;
    }
    for (const specifier of bindings?.elements ?? []) {
      if (specifier.propertyName) {
        refuse(specifier, "a name of Lit is changed as it is imported");
      }
      take(specifier, "lit", specifier.name.text, "name of Lit");
    }
  };

  const visit = (node, parent) => {
    if (isType(node) || isAmbient(node)) {
      return;
    }
    if (isName(node)) {
      identifier(node, parent);
    } else if (TEXTS.has(node.kind)) {
      // A browser leaves these characters out of an address.
      if (/javascript:/i.test(node.text.replaceAll(/[\0-\x20]/g, ""))) {
        refuse(node, "an address holds a script");
      }
    }
    if (KEYED.has(node.kind) && !isName(node.name)) {
      key(node.name);
    }
    switch (node.kind) {
      case SyntaxKind.BindingElement:
        if (node.propertyName && !isName(node.propertyName)) {
          if (isWholeText(node.propertyName)) {
            member(node, node.propertyName.text);
          } else {
            key(node.propertyName);
          }
        }
        break;
      case SyntaxKind.ElementAccessExpression: {
        const { argumentExpression: name, expression: of } = node;
        if (isWholeText(name)) {
          member(name, name.text);
        } else if (name.kind !== SyntaxKind.NumericLiteral && !(isName(of) && tables.has(of.text) && declared.get(of.text) === 1)) {
          refuse(name, "a member is looked up by a name that is not written out");
        }
        break;
      }
      case SyntaxKind.BinaryExpression:
        if (node.operatorToken.kind === SyntaxKind.EqualsToken) {
          pattern(node.left);
        }
        break;
      case SyntaxKind.ForOfStatement:
      case SyntaxKind.ForInStatement:
        pattern(node.initializer);
        break;
      case SyntaxKind.CallExpression:
        if (node.expression.kind === SyntaxKind.ImportKeyword) {
          refuse(node, "a module is imported as the program runs");
        }
        if (isName(node.expression) && TIMERS.includes(node.expression.text) && !isRunnable(node.arguments[0])) {
          refuse(node, "a timer is given something else than a function written there or a member of this");
        }
        break;
      case SyntaxKind.TaggedTemplateExpression:
        if (["html", "svg", "mathml"].includes(node.tag.text)) {
          markup(node.template);
        }
        break;
      case SyntaxKind.ImportDeclaration:
      case SyntaxKind.ExportDeclaration:
        if (node.moduleSpecifier) {
          importFrom(node);
        }
        break;
      default:
    }
    node.forEachChild((child) => {
      if (child.kind === SyntaxKind.BindingElement) {
        child.isOfObject = node.kind === SyntaxKind.ObjectBindingPattern;
      }
      visit(child, node);
    });
  };
  const pattern = (left) => {
    if (left.kind === SyntaxKind.ObjectLiteralExpression || left.kind === SyntaxKind.ArrayLiteralExpression) {
      refuse(left, "members are taken out of an object otherwise than by a declaration");
    }
  };

  /** Each element and attribute of a template. */
  const markup = (template) => {
    const spans = template.templateSpans ?? [];
    const whole = [template.head ?? template, ...spans.map((span) => span.literal)].map(({ text }) => text).join("\0");
    const rest = whole.replaceAll(/<\/?([^\s/>]+)((?:"[^"]*"|'[^']*'|[^"'>])*)>/g, (tag, element, attributes) => {
      take(template, "elements", element, "element");
      // What a frame shows is not the client's: nothing in it may run, open or go anywhere.
      if (/^<iframe/i.test(tag) && !/\ssandbox=""(?=\s|$)/.test(attributes)) {
        refuse(template, "an iframe has no empty sandbox attribute");
      }
      const names = attributes.replaceAll(/=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+)/g, " ");
      for (const name of names.split(/[\s/]+/).filter((name) => name !== "")) {
        take(template, "attributes", name, "attribute");
      }
      return "";
    });
    if (rest.includes("<")) {
      refuse(template, "a template holds something else than elements that end");
    }
  };

  file.forEachChild((child) => {
    visit(child, file);
  });
  return found;
}

/** `_$litType$` and its like: what Lit knows its own things by. */
const isOfLit = (name) => name.startsWith("_$");

/** Not a string, which a timer would run as script. */
const isRunnable = (given) =>
  given?.kind === SyntaxKind.ArrowFunction ||
  given?.kind === SyntaxKind.FunctionExpression ||
  (given?.kind === SyntaxKind.PropertyAccessExpression && given.expression.kind === SyntaxKind.ThisKeyword);

/** The violations of every module of `directory`, and what is allowed without need. */
export function violationsOf(directory, allowed = ALLOWED) {
  const api = new API();
  try {
    const modules = readdirSync(directory, { recursive: true }).filter((path) => /\.[cm]?[jt]sx?$/.test(path));
    if (modules.length === 0) {
      throw new Error(`${directory} has no module`);
    }
    const used = new Set();
    const found = modules.sort().flatMap((path) => {
      return violations(api, path, readFileSync(join(directory, path), "utf8"), allowed, used);
    });
    for (const [table, names] of Object.entries(allowed)) {
      for (const name of names.filter((name) => !used.has(`${table} ${name}`))) {
        found.push(`the lint allows ${name} (${table}), which nothing uses`);
      }
    }
    return found;
  } finally {
    api.close();
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const found = violationsOf(fileURLToPath(new URL("src", import.meta.url)));
  for (const violation of found) {
    console.error(`web/src: ${violation}`);
  }
  process.exitCode = found.length > 0 ? 1 : 0;
}
