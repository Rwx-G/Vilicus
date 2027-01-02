// Says what web/src may use of the platform and of Lit, and refuses the rest (Story 7.3, AC3; AD-19, D180), on the
// syntax tree of the TypeScript compiler. No way from a string to HTML or script is among it, nor a store that a
// script of the page could read a secret from: the one there is keeps a key that no script reads, in one module. What a new part
// of the client needs is added here, once somebody read what it does.
//
// It also refuses a text shown to a person that does not come from the catalogs (Story 7.4, AC1; FR-110, D181): in a
// template, in an attribute or a member that is shown or read out, in a style sheet or in the document. What stands
// there is a call of `text`, or a template that is held to the same. Other literals are left alone, but for a
// sentence, which no module but a catalog has a use for. An error that is thrown is for developers, and may have one.
// This finds mistakes, and proves nothing: what a text is given is followed through the variables of its own module,
// and not into a parameter, a field, what a function returns or another module.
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

import { languages } from "./src/language.ts";

/** What the client may use. An entry that nothing uses is refused too. */
export const ALLOWED = {
  /** Names of `lit`, the one package it imports from. */
  lit: [
    "css", "html", "LitElement", "nothing", "PropertyValues", "TemplateResult",
  ],
  /** Names that no module of the client declares. */
  globals: [
    "AbortController", "AbortSignal", "addEventListener", "Array", "AuthenticatorAssertionResponse",
    "AuthenticatorAttestationResponse", "BigInt", "BroadcastChannel", "clearTimeout", "crypto", "customElements",
    "DataView", "Date", "document", "DOMException", "Event", "fetch", "history", "HTMLAnchorElement", "indexedDB",
    "Intl", "JSON", "location", "Map", "Math", "MutationObserver", "navigator", "Number", "Object", "performance",
    "Promise", "PublicKeyCredential", "RangeError", "removeEventListener", "sessionStorage", "Set", "setTimeout",
    "TextDecoder", "TextEncoder", "Uint8Array", "URL",
  ],
  /** Members that the platform has on any of its objects: whose member one is, is not known here. */
  members: [
    "abort", "aborted", "abs", "activeElement", "add", "addEventListener", "address", "after", "all", "altKey", "any",
    "at", "attestationObject", "authenticatorData", "before", "body", "buffer", "button", "canParse", "cause",
    "ceil", "challenge", "clientDataJSON", "clipboard", "clone", "close", "code", "codePointAt", "composedPath",
    "counter", "create", "createObjectStore", "credential", "credentials", "ctrlKey", "data", "decode", "define",
    "delete", "destination", "device", "digest", "disconnect", "dispatchEvent", "documentElement", "done", "encode",
    "entries", "error", "every", "exec", "exportKey", "filter", "find", "flatMap", "focus", "format", "from",
    "fromBase64", "fromHex", "generateKey", "get", "getBigUint64", "getItem", "getRandomValues", "getReader",
    "getRegistrations", "getTime", "groups", "has", "hasOwn", "headers", "held", "hidden", "host", "hostname",
    "hours", "href", "id", "importKey", "includes", "index", "instance",
    "isArray", "isConnected", "isInteger", "join", "json", "key", "kind", "lang", "language", "length", "links",
    "lock", "locks", "login", "map", "mark", "matchAll", "metaKey", "method", "minutes", "name", "next", "nonce",
    "now", "objectStore", "observe", "ok", "open", "origin", "padStart", "page", "parse", "password", "path",
    "pathname", "persist", "pop", "port", "postMessage", "preventDefault", "privateKey", "publicKey", "push",
    "pushState", "put", "querySelector", "querySelectorAll", "random", "randomUUID", "range", "rawId", "read",
    "reason", "reload", "removeEventListener", "removeItem", "replaceAll", "request", "response", "result", "resume", "round",
    "select", "serviceWorker", "sessionId", "set", "setBigUint64", "setItem", "setUint32", "shadowRoot", "shiftKey",
    "sign", "signal", "signature", "since", "size", "slice", "some", "sort", "split", "startsWith", "state", "step", "stepUp",
    "storage", "stringify", "subject", "subtle", "switch", "target", "test", "timeout", "title", "toBase64", "toHex",
    "toISOString", "toString",
    "toUpperCase", "transaction", "trim", "trunc", "unlock", "unregister", "userHandle", "username", "value",
    "version", "writeText",
  ],
  /** In a template of Lit. */
  elements: [
    "a", "bdi", "button", "code", "details", "div", "fieldset", "form", "h1", "h2", "header", "iframe", "img",
    "input", "label", "legend", "li", "main", "ol", "p", "picture", "section", "source", "span", "strong", "summary",
    "ul", "vilicus-account-notice", "vilicus-additions", "vilicus-additions-notice", "vilicus-admin-recovery",
    "vilicus-alert-count", "vilicus-alert-parts", "vilicus-alerts", "vilicus-audit-log", "vilicus-audit-sink",
    "vilicus-change-passphrase", "vilicus-clock-notice", "vilicus-confirm-audit-sink",
    "vilicus-confirm-audit-sink-removal", "vilicus-confirm-clock", "vilicus-confirm-destination",
    "vilicus-confirm-enrolling", "vilicus-confirm-own-destination", "vilicus-confirm-passkey",
    "vilicus-confirm-passkey-removal", "vilicus-confirm-passphrase", "vilicus-confirm-private-destination",
    "vilicus-confirm-private-destination-removal", "vilicus-confirm-refusal", "vilicus-confirm-replacing",
    "vilicus-confirm-resume", "vilicus-confirm-taking-over", "vilicus-devices", "vilicus-enroll",
    "vilicus-enroll-from-host", "vilicus-enroll-passphrase", "vilicus-foreign-text", "vilicus-kill-switch-notice",
    "vilicus-member-list", "vilicus-pair", "vilicus-passkey-check", "vilicus-private-destinations", "vilicus-private-place",
    "vilicus-profile",
    "vilicus-reenroll", "vilicus-replace-code", "vilicus-setup-admin", "vilicus-setup-check", "vilicus-setup-code",
    "vilicus-setup-destination", "vilicus-setup-name", "vilicus-setup-secret", "vilicus-stop-everything",
    "vilicus-time-left", "vilicus-unlock", "vilicus-unlocked",
  ],
  attributes: [
    ".about", ".account", ".asked", ".checked", ".chosen", ".follow", ".foreign", ".held", ".isAdmin", ".isAgain", ".isComingBack",
    ".isEnrolling", ".isLocked", ".isLockedHere", ".isOnAccount", ".isOvertaken", ".isUnlocked", ".lifts", ".made",
    ".member", ".named", ".next", ".notices", ".offered", ".ofMember", ".overAt", ".overKey", ".own", ".place",
    ".proposed", ".told", ".whenOver", ".whenTold", ".whenUnlocked", ".whenWritten", ".windowEnd", "?checked",
    "?disabled", "?hidden", "@change", "@changed", "@chosen", "@click", "@confirmed", "@exhausted", "@going",
    "@input", "@kept", "@locked", "@made", "@named", "@opened", "@over", "@overtaken", "@removed", "@renaming", "@submit",
    "@unproven", "alt", "aria-describedby",
    "aria-invalid", "autocapitalize", "autocomplete", "class", "dir", "for", "height", "href", "id", "inputmode", "media", "name",
    "required", "role", "sandbox", "spellcheck", "src", "srcset", "tabindex", "title", "translate", "type", "width",
  ],
};

/** Lit's templates are safe as templates: called as functions, they take any array that looks like one. */
const TAGS = ["html", "svg", "mathml", "css"];
const TIMERS = ["setTimeout", "setInterval"];

/** What a person sees or hears of an element besides its content: attributes and members, without hyphens or capitals. */
const SHOWN = new Set([
  "alt", "ariabraillelabel", "ariabrailleroledescription", "ariadescription", "arialabel", "ariaplaceholder",
  "ariaroledescription", "ariavaluetext", "innertext", "label", "outertext", "placeholder", "textcontent", "title", "value",
]);
const isShown = (name) => SHOWN.has(name?.replaceAll(/[-.?@]/g, "").toLowerCase());
/** The modules of web/src that hold texts. */
const CATALOGS = languages.map((language) => `text/${language}.ts`);
const TEXTS_MODULE = "text.ts";
const SENTENCE = /\p{L}\s+\p{L}/u;
/** The one that reads the language of the page, and the one that sets it. */
const LANGUAGE_MODULES = ["language.ts", "set-language.ts"];
const COMPONENT_MODULE = "component.ts";
/** The one that keeps anything in the browser: a key that no script can read, and what goes with it. */
const DEVICE_MODULE = "device.ts";
/**
 * Whether the style sheet `source` could show a text. Many properties do, by way of others too, so a string stands
 * only where none is shown: in the areas of a grid and the names of fonts. A selector or an address needs no quotation
 * marks.
 */
const isStyledText = (source) => {
  const rules = source.replaceAll(/\/\*.*?\*\//gs, " ").replaceAll(/(?<![\w-])(?:grid-template-areas|font-family)\s*:[^;}]*/g, "");
  return /["']|\battr\(/.test(rules.replaceAll(/""|''/g, ""));
};
/**
 * Whether each value of the style sheet `source`, where a \0 stands for one, is where a rule or a declaration begins.
 * What Lit takes there is another style sheet, which was held to the same, and no string.
 */
const hasPartsAlone = (source) => !/[^\s{};\0]\s*\0/.test(source.replaceAll(/\/\*.*?\*\//gs, " "));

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
const FUNCTIONS = new Set([
  SyntaxKind.ArrowFunction,
  SyntaxKind.FunctionExpression,
  SyntaxKind.FunctionDeclaration,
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
/** `node` without what only says its type. */
const plain = (node) =>
  node?.kind === SyntaxKind.AsExpression || node?.kind === SyntaxKind.SatisfiesExpression ? plain(node.expression) : node;
/** Operators whose result may hold what stands on either side. */
const EITHER = new Set([SyntaxKind.PlusToken, SyntaxKind.BarBarToken, SyntaxKind.QuestionQuestionToken]);
const isAssignment = ({ kind }) => kind >= SyntaxKind.FirstAssignment && kind <= SyntaxKind.LastAssignment;
/** A method that says it gives a template. */
const isOfTemplate = ({ kind, type }) =>
  kind === SyntaxKind.MethodDeclaration && type?.typeName?.text === "TemplateResult";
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
  const place = path.replaceAll("\\", "/");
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
  const isTextsModule = (from) => posix.join(posix.dirname(place), from) === TEXTS_MODULE;
  /** What the module has that is shown: `text` of the catalogs, names of Lit, and methods that give a template. */
  const shows = { text: false, lit: new Set(), methods: new Set() };
  /** What the variables of the module begin with, by their names. */
  const beginnings = new Map();
  const gather = (node) => {
    if (isAmbient(node)) {
      return;
    }
    if (node.kind === SyntaxKind.ImportDeclaration && isTextsModule(node.moduleSpecifier.text)) {
      const names = node.importClause?.namedBindings?.elements ?? [];
      shows.text ||= names.some(({ name, propertyName }) => name.text === "text" && !propertyName);
    }
    if (node.kind === SyntaxKind.ImportSpecifier && node.parent.parent.parent.moduleSpecifier.text === "lit") {
      shows.lit.add(node.name.text);
    }
    if (node.kind === SyntaxKind.VariableDeclaration && isName(node.name) && node.initializer) {
      beginnings.set(node.name.text, node.initializer);
    }
    if (isOfTemplate(node)) {
      shows.methods.add(node.name.text);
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
        if (plain(initializer)?.kind === SyntaxKind.ObjectLiteralExpression && isName(name)) {
          tables.add(name.text);
        }
      }
    }
    node.forEachChild(gather);
  };
  file.forEachChild(gather);

  /** A call of `text`, the one of the catalogs. */
  const isText = ({ kind, expression }) =>
    kind === SyntaxKind.CallExpression &&
    isName(expression) &&
    expression.text === "text" &&
    shows.text &&
    declared.get("text") === 1;
  /** `name`, as Lit gives it. */
  const isLits = (node, name) => isName(node) && node.text === name && shows.lit.has(name) && declared.get(name) === 1;
  /** Refuses what is shown to a person and is neither a text of the catalogs nor a template. */
  const shown = (node) => {
    const { kind } = node;
    if (kind === SyntaxKind.ParenthesizedExpression) {
      shown(node.expression);
    } else if (kind === SyntaxKind.ConditionalExpression) {
      shown(node.whenTrue);
      shown(node.whenFalse);
    } else if (eachOf(node)) {
      shown(eachOf(node));
    } else if (!(isWholeText(node) && node.text === "") && !isText(node) && !isTemplate(node) && !isLits(node, "nothing")) {
      refuse(node, "what is shown here is no text of the catalogs: use text() of web/src/text.ts, or a template");
    }
  };
  /** What stands for each member of a list, where `node` is `list.map((member) => ...)`. */
  const eachOf = ({ kind, expression, arguments: [each] = [] }) =>
    kind === SyntaxKind.CallExpression &&
    expression.kind === SyntaxKind.PropertyAccessExpression &&
    expression.name.text === "map" &&
    each?.kind === SyntaxKind.ArrowFunction &&
    each.body.kind !== SyntaxKind.Block
      ? each.body
      : undefined;
  /** A template, or a call of a method that gives one. */
  const isTemplate = ({ kind, tag, expression }) =>
    (kind === SyntaxKind.TaggedTemplateExpression && isLits(tag, "html")) ||
    (kind === SyntaxKind.CallExpression &&
      expression.kind === SyntaxKind.PropertyAccessExpression &&
      expression.expression.kind === SyntaxKind.ThisKeyword &&
      shows.methods.has(expression.name.text));
  /** What the variable `name` begins with, if the module has one thing of that name alone. */
  const beginningOf = (name) => (declared.get(name) === 1 ? beginnings.get(name) : undefined);
  /**
   * Refuses the words that what stands at a place of a text can be: `node`, or what a variable or a table of the module
   * gives it. What is only compared, or passed to a function, is not shown.
   */
  const given = (node, followed = new Set()) => {
    const go = (...nodes) => {
      for (const next of nodes) {
        given(next, followed);
      }
    };
    if (TEXTS.has(node.kind) && /\p{L}/u.test(node.text)) {
      refuse(node, "a text is given words that are in no catalog");
      return;
    }
    switch (node.kind) {
      case SyntaxKind.Identifier: {
        const beginning = beginningOf(node.text);
        if (beginning && !followed.has(node.text)) {
          followed.add(node.text);
          go(beginning);
        }
        break;
      }
      case SyntaxKind.ParenthesizedExpression:
      case SyntaxKind.AsExpression:
      case SyntaxKind.SatisfiesExpression:
      case SyntaxKind.NonNullExpression:
      case SyntaxKind.SpreadAssignment:
      case SyntaxKind.SpreadElement:
        go(node.expression);
        break;
      case SyntaxKind.ConditionalExpression:
        go(node.whenTrue, node.whenFalse);
        break;
      case SyntaxKind.BinaryExpression:
        if (EITHER.has(node.operatorToken.kind)) {
          go(node.left, node.right);
        } else if (node.operatorToken.kind === SyntaxKind.AmpersandAmpersandToken) {
          go(node.right);
        }
        break;
      case SyntaxKind.TemplateExpression:
        go(node.head, ...node.templateSpans.flatMap(({ expression, literal }) => [expression, literal]));
        break;
      case SyntaxKind.ObjectLiteralExpression:
        go(...node.properties);
        break;
      case SyntaxKind.PropertyAssignment:
        go(node.initializer);
        break;
      case SyntaxKind.ShorthandPropertyAssignment:
        go(node.name);
        break;
      case SyntaxKind.PropertyAccessExpression:
      case SyntaxKind.ElementAccessExpression: {
        const table = isName(node.expression) && plain(beginningOf(node.expression.text));
        if (table?.kind === SyntaxKind.ObjectLiteralExpression) {
          const { text: name } = node.name ?? node.argumentExpression;
          const members = table.properties.filter((property) => property.name?.text === name);
          go(...(members.length > 0 ? members : table.properties));
        }
        break;
      }
      default:
    }
  };
  /** What `render`, or a method that says it gives a template, returns. A function within it is one of its own. */
  const returned = (node) => {
    if (node.kind === SyntaxKind.ReturnStatement && node.expression) {
      shown(node.expression);
    }
    if (!FUNCTIONS.has(node.kind)) {
      node.forEachChild(returned);
    }
  };

  /** A name after a dot, in brackets or taken out of an object. */
  const member = (node, name) => {
    if (isOfLit(name)) {
      refuse(node, `${name} is Lit's own`);
    } else if (name === "lang" && !LANGUAGE_MODULES.includes(place)) {
      refuse(node, `the language of the page is read and set in ${LANGUAGE_MODULES.join(" and ")} alone`);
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
    if (name === "indexedDB" && place !== DEVICE_MODULE) {
      refuse(node, `what the browser keeps is read and written in ${DEVICE_MODULE} alone`);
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
      const target = posix.join(posix.dirname(place), from);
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
      if (specifier.name.text === "LitElement" && place !== COMPONENT_MODULE) {
        refuse(specifier, `a component is made from Component of ${COMPONENT_MODULE}, which follows the language`);
      }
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
      if (SENTENCE.test(node.text) && !CATALOGS.includes(place) && !isInTemplate(node) && !isOfError(parent)) {
        refuse(node, "a sentence is written outside the catalogs (web/src/text/)");
      }
    }
    if (KEYED.has(node.kind) && !isName(node.name)) {
      key(node.name);
    }
    if (isOfTemplate(node) || (KEYED.has(node.kind) && node.name.text === "render")) {
      if (node.body) {
        node.body.forEachChild(returned);
      } else if (node.kind !== SyntaxKind.MethodDeclaration) {
        refuse(node, "render is no method, so that what it shows is not known to be a text of the catalogs");
      }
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
        if (isAssignment(node.operatorToken)) {
          pattern(node.left);
          const { name, argumentExpression } = node.left;
          if (isShown((name ?? argumentExpression)?.text)) {
            shown(node.right);
          }
        }
        break;
      case SyntaxKind.ForOfStatement:
      case SyntaxKind.ForInStatement:
        pattern(node.initializer);
        break;
      case SyntaxKind.CallExpression:
        if (isText(node)) {
          for (const argument of node.arguments.slice(1)) {
            given(argument);
          }
        }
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
        } else if (node.tag.text === "css") {
          const { head, templateSpans: spans = [] } = node.template;
          const rules = [head ?? node.template, ...spans.map(({ literal }) => literal)].map(({ text }) => text).join("\0");
          if (isStyledText(rules) || !hasPartsAlone(rules)) {
            refuse(node, "a style sheet has a string or a value, which could show a text that is in no catalog");
          }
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

  /** Each element and attribute of a template, and what it shows. */
  const markup = (template) => {
    const spans = template.templateSpans ?? [];
    const texts = [template.head ?? template, ...spans.map((span) => span.literal)].map(({ text }) => text);
    // An expression becomes its number between two characters that no source has.
    const whole = texts.map((text, index) => (index === 0 ? text : `\0${index - 1}\0${text}`)).join("");
    const shownAt = (text) => {
      const words = text.replaceAll(/\0(\d+)\0/g, (_, index) => {
        shown(spans[index].expression);
        return "";
      });
      if (/\S/.test(words)) {
        refuse(template, `"${words.trim()}" is written in a template, and in no catalog`);
      }
    };
    const rest = whole.replaceAll(/<\/?([^\s/>]+)((?:"[^"]*"|'[^']*'|[^"'>])*)>/g, (tag, element, attributes) => {
      take(template, "elements", element, "element");
      // What a frame shows is not the client's: nothing in it may run, open or go anywhere.
      if (/^<iframe/i.test(tag) && !/\ssandbox=""(?=\s|$)/.test(attributes)) {
        refuse(template, "an iframe has no empty sandbox attribute");
      }
      const names = attributes.replaceAll(/([^\s/=]*)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)/g, (_, name, value) => {
        if (isShown(name)) {
          shownAt(value.replace(/^(["'])(.*)\1$/s, "$2"));
        }
        return `${name} `;
      });
      for (const name of names.split(/[\s/]+/).filter((name) => name !== "")) {
        take(template, "attributes", name, "attribute");
      }
      return "";
    });
    if (rest.includes("<")) {
      refuse(template, "a template holds something else than elements that end");
    } else {
      shownAt(rest);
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

/** What stands in a template is judged by where it stands: a list of classes is no sentence. */
const isInTemplate = ({ parent }) =>
  parent !== undefined && (parent.kind === SyntaxKind.TaggedTemplateExpression || isInTemplate(parent));

/** The message of an error that is thrown, which developers read. */
const isOfError = ({ kind, expression }) =>
  kind === SyntaxKind.NewExpression && isName(expression) && /^\w*Error$/.test(expression.text);

/** What the document `path`, or the style sheet, says by itself. A `{{name}}` is filled in from the catalogs. */
export function wordsOutside(path, source) {
  const refused = [`${path}: it shows a text that is in no catalog`];
  if (path.endsWith(".css")) {
    return isStyledText(source) ? refused : [];
  }
  const own = source.replaceAll(/\{\{\w+\}\}/g, "");
  const attributes = [...own.matchAll(/([\w-]+)\s*=\s*"\s*[^"\s][^"]*"/g)];
  const hasWords = /\S/.test(own.replaceAll(/<[^>]*>/g, "")) || attributes.some(([, name]) => isShown(name));
  return hasWords ? refused : [];
}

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
    for (const path of readdirSync(directory, { recursive: true }).filter((path) => /\.(html|css)$/.test(path))) {
      found.push(...wordsOutside(path, readFileSync(join(directory, path), "utf8")));
    }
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
