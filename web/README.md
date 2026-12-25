---
author: Rwx-G
---

# Web client

The front end of Vilicus (`doc/architecture-spine.md`, AD-14 and AD-19): Lit components in TypeScript, bundled with esbuild. The Gateway embeds the bundle and serves it under a strict content security policy (`crates/vilicus-gateway/src/pages.rs`).

| Path | What it is |
|---|---|
| `src/main.ts`, `src/shell.ts` | What the page loads, and the frame around each page |
| `src/pages.ts` | The pages by their address. The build gives the table to the Gateway |
| `src/instance.ts` | What a member is told of the state of the instance |
| `src/session.ts`, `src/passkey.ts` | What a member is told of their session, and the ceremonies of the browser |
| `src/confirm.ts`, `src/confirmation.ts` | The element that has a member confirm an action with their passkey. No page uses it yet, so the bundle does not have it: the first story with such an action does |
| `src/text.ts` | Every text |
| `src/client.css`, `src/index.html` | The colours and the document |
| `src/api/request.ts` | A request, and the check of its answer |
| `src/api/client-api.generated.ts` | The requests, answers and errors, printed by `vilicus-proto`. Never edited or formatted by hand |
| `src/api/values.ts` | The forms of the API, made of any other value here alone: ids, instants, 64-bit integers and bytes |
| `build.mjs` | Writes the bundle, `crates/vilicus-gateway/client/`, which is committed as it is built and never edited. It is in that crate because a shipped crate compiles its own files alone (D102) |
| `lint.mjs` | What the client may use of the platform and of Lit. The rest is refused, above all the ways from a string to HTML |
| `words.mjs` | What a script is made of, to hold the bundle to its sources without the word of esbuild |
| `LICENSE-LIT.txt` | The licence of Lit, which the package ships |
| `test/` | The tests that need no browser |
| `test/samples.generated.ts` | Vectors printed by the tests of `vilicus-proto`, which replay them too |
| `test/older-client.ts` | How a client handles an error it does not know, and what the compiler refuses when it does not |
| `browser/` | The tests in Chrome and Firefox, against the executable itself. Those of passkeys have a Core of the testbed, which enrols members as no route of the product does, and an authenticator that each browser plays itself; `browser/firefox.mjs` reaches that of Firefox |
| `check.sh` | The packages, the types, the lint, the tests and the bundle, in the pinned Node image |

After a change of the client, the bundle is written again and committed with it. No Rust build runs Node.

```bash
bash web/check.sh --write
bash web/browser/run.sh <path of vilicus> <path of vilicus-testbed>
```

Both are built for Debian 13. What the browsers sign in the tests of passkeys is left in `browsers.json`, beside the screenshots. The Core and its oracle replay a copy of it, `crates/vilicus-proto/tests/data/webauthn/browsers.json`, which is written again when a browser changes what it sends.

The browsers are pinned in `browser/Dockerfile`, by version and hash. The tests name the versions too, and fail when the two differ.

A type of the API is declared in `crates/vilicus-proto/src/client.rs`, a route in `client/route.rs` and an error in `client/error.rs`. The tests of that crate then fail until the generated files are printed again:

```bash
VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto --frozen --config ci/cargo-vendored.toml generated
```

A new npm package needs the owner's approval, an entry in `ci/web_packages.toml` and an exact version in `package.json`. The lockfile is written in the image `check.sh` names, with `npm install --package-lock-only --ignore-scripts`.
