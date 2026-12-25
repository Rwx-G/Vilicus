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
| `src/text.ts` | Every text |
| `src/client.css`, `src/index.html` | The colours and the document |
| `src/api/request.ts` | A request, and the check of its answer |
| `src/api/client-api.generated.ts` | The requests, answers and errors, printed by `vilicus-proto`. Never edited or formatted by hand |
| `src/api/external-content.generated.ts` | The origin of external content, printed in the same way |
| `src/api/values.ts` | The forms of the API, made of any other value here alone: ids, instants, 64-bit integers and bytes |
| `build.mjs` | Writes the bundle, `crates/vilicus-gateway/client/`, which is committed as it is built and never edited. It is in that crate because a shipped crate compiles its own files alone (D102) |
| `lint.mjs` | What the client may use of the platform and of Lit. The rest is refused, above all the ways from a string to HTML |
| `words.mjs` | What a script is made of, to hold the bundle to its sources without the word of esbuild |
| `LICENSE-LIT.txt` | The licence of Lit, which the package ships |
| `test/` | The tests that need no browser |
| `test/samples.generated.ts` | Vectors printed by the tests of `vilicus-proto`, which replay them too |
| `test/older-client.ts` | How a client handles an error it does not know, and what the compiler refuses when it does not |
| `browser/` | The tests in Chrome and Firefox, against the executable itself |
| `browser/external/` | Those of external content: hostile records, their attacker, the reverse proxies, and what browsers are known to do |
| `browser/external-content/` | The hostile content, which the tests of `vilicus-gateway` read too |
| `check.sh` | The packages, the types, the lint, the tests and the bundle, in the pinned Node image |

After a change of the client, the bundle is written again and committed with it. No Rust build runs Node.

```bash
bash web/check.sh --write
bash web/browser/run.sh <path of vilicus, built for Debian 13>
bash web/browser/external.sh <path of vilicus> <path of vilicus-testbed>
```

The browsers are pinned in `browser/Dockerfile`, by version and hash. The tests name the versions too, and fail when the two differ.

A type of the API is declared in `crates/vilicus-proto/src/client.rs`, a route in `client/route.rs` and an error in `client/error.rs`. The tests of that crate then fail until the generated files are printed again:

```bash
VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto --frozen --config ci/cargo-vendored.toml generated
```

A new npm package needs the owner's approval, an entry in `ci/web_packages.toml` and an exact version in `package.json`. The lockfile is written in the image `check.sh` names, with `npm install --package-lock-only --ignore-scripts`.
