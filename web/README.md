---
author: Rwx-G
---

# Web client

The front end of Vilicus (`doc/architecture-spine.md`, AD-14 and AD-19). Story 7.2 begins it with the types of the client API; the client itself comes with Story 7.3.

| Path | What it is |
|---|---|
| `src/api/client-api.generated.ts` | The requests, answers and errors, printed by `vilicus-proto`. Never edited or formatted by hand |
| `src/api/values.ts` | The forms of the API, made of any other value here alone: ids, instants, 64-bit integers and bytes |
| `test/samples.generated.ts` | Vectors printed by the tests of `vilicus-proto`, which replay them too |
| `test/older-client.ts` | How a client handles an error it does not know, and what the compiler refuses when it does not |
| `check.sh` | The packages, the types and the tests, in the pinned Node image |

A type of the API is declared in `crates/vilicus-proto/src/client.rs`, a route in `client/route.rs` and an error in `client/error.rs`. The tests of that crate then fail until the generated files are printed again:

```bash
VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto --frozen --config ci/cargo-vendored.toml generated
```

A new npm package needs the owner's approval, an entry in `ci/web_packages.toml` and an exact version in `package.json`. The lockfile is written in the image `check.sh` names, with `npm install --package-lock-only --ignore-scripts`.
