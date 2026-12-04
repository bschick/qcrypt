# Agent Instructions for qcrypt Monorepo

This document provides instructions for Human or AI agents working on the `qcrypt` monorepo. For app-specific details, see the `AGENTS.md` in each app directory.

## 1. Monorepo Overview

`qcrypt` is an Nx monorepo managed with pnpm. It contains:

| Directory | Description |
|-----------|-------------|
| `apps/web/` | Angular single-page application for client-side text encryption/decryption ([AGENTS.md](apps/web/AGENTS.md)) |
| `apps/server/` | AWS Lambda backend API server for user auth, passkeys, and recovery ([AGENTS.md](apps/server/AGENTS.md)) |
| `apps/cli/` | Command-line interface for encryption/decryption |
| `libs/crypto/` | Shared cryptographic library used by `web` and `cli` |
| `libs/api/` | Shared API request/response types used by `web` and `server` |

- **Source Repository:** [qcrypt on GitHub](https://github.com/bschick/qcrypt)
- **Package Manager:** pnpm (version pinned in `package.json` via `packageManager` field)
- **Build System:** Nx

---

## 2. One-time Dev/Test Environment Setup

### a. Create an Ubuntu VM

Create an up-to-date Ubuntu 24.04 (or similar) VM.

### b. (Optional) LXC Container

To simplify version testing, log into the Ubuntu VM as a user with sudo permission and run:

```bash
sudo snap install lxd
sudo adduser $USER lxd
newgrp lxd
lxd init --auto
lxc launch ubuntu:24.04 qcrypt -c security.nesting=true
lxc exec qcrypt -- /bin/bash
```

### c. Install Dependencies

Log into either the LXC container (via `lxc exec` above) or the Ubuntu VM as a user with sudo permission and run:

```bash
sudo apt update && sudo apt dist-upgrade -y
sudo apt install -y git ca-certificates
cd ~
git clone https://github.com/bschick/qcrypt.git && cd qcrypt
./ubsetup.sh 2>&1 | tee ubsetup.log
```

**pnpm comes from Corepack**, which ships with Node 24. `ubsetup.sh` runs `sudo corepack enable pnpm`, and Corepack's `pnpm` command then runs the version pinned in `package.json`'s `packageManager` field. On macOS, run `corepack enable pnpm` (first `brew install corepack` if `corepack --version` fails). Do not also install pnpm with npm, Homebrew or `pnpm self-update`.

### d. Background Environment (Non-Interactive Shells)

When AI agents or automated tooling execute commands, they often spawn non-interactive background shells. These environments typically ignore `.zshrc`, `.bashrc`, and `.zprofile` and dynamically linked binaries (like Homebrew's `pnpm` or NVM's `node`) may fail to resolve.

To ensure non-interactive shells works, export the required paths in a profile evaluated by all execution modes:
- **Zsh:** Add the exports to `~/.zshenv` (e.g., `echo 'export PATH="/opt/homebrew/bin:/opt/homebrew/opt/node@24/bin:$PATH"' >> ~/.zshenv`).
- **Bash:** Use `~/.bash_env` and ensure `BASH_ENV` points to it.

Corepack asks before it downloads a pnpm version for the first time, and a non-interactive shell cannot answer. After the `packageManager` pin changes, run `pnpm -v` once in an interactive shell in the repo.

**Very important (particularly for AI agents):** After setup, you must successfully run both the Unit and End-to-End test suites described in [`apps/web/AGENTS.md`](apps/web/AGENTS.md) with all tests passing *before* making any other changes. This helps distinguish environment setup problems from errors introduced by your changes.

---

## 3. Command Reference

The `pnpm` scripts in `package.json` call `nx` under the hood. You can use either form.

### Build Commands

| What | pnpm script | Direct Nx equivalent |
|------|------------|---------------------|
| Web build (production + SRI) | `pnpm build:web` | `pnpm nx build web --configuration production --subresource-integrity` |
| Server build (test) | `pnpm build:server` | `pnpm nx build server` |
| Server build (prod) | `pnpm build:server:prod` | `pnpm nx build-min server` |
| CLI build | `pnpm build:cli` | `pnpm nx build cli` |
| CLI build (minified) | `pnpm build:cli:min` | `pnpm nx build-min cli` |
| libcrux WASM (`crux`) rebuild | `pnpm build:libs:crux` | *(container; see below)* |
| libcrux WASM (`crux`) verify | `pnpm verify:libs:crux` | *(container; see below)* |
| libsodium.js (`sodium`) rebuild | `pnpm build:libs:sodium` | *(container; see below)* |
| libsodium.js (`sodium`) verify | `pnpm verify:libs:sodium` | *(container; see below)* |
| Protocol PDF and stanza images rebuild | `pnpm build:protocol` | *(container; see below)* |
| Protocol PDF and stanza images verify | `pnpm verify:protocol` | *(container; see below)* |

`build:server` writes `dist/server-test` unminified; `build:server:prod` writes `dist/server` minified.
Either takes `--min` or `--no-min` to override the minification default, and `QC_SERVER_OUT` to
override the directory. Do not call the Nx targets directly — the pnpm scripts are what run
`pnpm check` and pick the output directory.

#### Rebuilding the WebAssembly libraries (`crux`, `sodium`)

Two libraries are built in a container. Their outputs are committed, so normal builds, tests, and CI do not need one.

- `libs/crypto/crux/` wraps [libcrux](https://github.com/cryspen/libcrux) ML-DSA-65 for WebAssembly and generates `libs/crypto/src/lib/crux/`.
- `libs/crypto/sodium/` is qcrypt's build of [libsodium.js](https://github.com/jedisct1/libsodium.js) with `sodium.stackzero()` added. The root `package.json` links `libsodium` and `libsodium-wrappers` to it instead of the npm releases. Switch back once an npm release includes `stackzero()`.

**Prerequisite:** Podman, which `ubsetup.sh` installs. Without Podman, the scripts use Docker, which needs your user in the `docker` group.

**Rebuild** with `pnpm build:libs:crux` or `pnpm build:libs:sodium` after changing any of that library's inputs; `pnpm test` fails until you do. Then commit the regenerated files, the library's `manifest.json`, and the inputs you changed. Neither script is part of an aggregate build.

**Verify** with `pnpm verify:libs:crux` or `pnpm verify:libs:sodium` when reviewing a change to either library. They rebuild and fail unless the committed files match.

Each library's `regen.mjs` and `Containerfile` describe how its build pins and checks its inputs.

#### Rebuilding the protocol document (`protocol8.pdf`, stanza images)

`apps/web/src/assets-src/main.tex` is the source of `apps/web/src/assets/protocol8/protocol8.pdf`, of the stanza PNGs that the help page's protocol section shows, and of each image's `width` and `height` in `protocol8.component.html`. All three are built in a container, so they are byte-identical on any machine.

**Rebuild** with `pnpm build:protocol` after changing `main.tex`, then commit the files it lists. It writes only files whose content changed.

**Verify** with `pnpm verify:protocol`. It rebuilds and fails unless the committed PDF, images and sizes match.

The build pairs stanzas with the page's `<h2>`/`<img>` entries in order and stops if a heading does not match its stanza's title. To add or move a stanza, update the page's entries first; the image names come from there. `apps/web/scripts/protocol/regen.mjs` and its `Containerfile` describe the build and its pins.

### Code Quality (Biome)

Formatting and linting use [Biome](https://biomejs.dev) (config: `biome.json`). Biome covers **TS/JS, JSON, SCSS and YAML**, and the e2e specs keep their own ESLint check (`lint:e2e`). Angular HTML templates are formatted by Prettier (`.prettierrc.json`, 2-space indent, `.prettierignore` limits it to `*.html`) via the editor's Prettier extension only; Prettier is not a package dependency and `pnpm check` does not cover templates. Biome's HTML support is experimental and does not parse Angular template syntax, so it stays off.

| What | pnpm script | Notes |
|------|------------|-------|
| Check format + lint (read-only) | `pnpm check` | runs with `--error-on-warnings`, so **any** diagnostic fails |
| Apply format + safe fixes | `pnpm check:fix` | safe fixes only; unsafe fixes need `pnpm exec biome check --write --unsafe <path>` |

The repo sits at **zero** Biome diagnostics. `--error-on-warnings` is what keeps it there: a new warning blocks the build instead of quietly accumulating. When a rule genuinely can't be satisfied, add an inline `biome-ignore` with a real reason rather than lowering the rule's severity.

**Scoping:** both scripts take an optional path — with no argument they cover the whole repo; pass a file or directory to narrow. The `--` separator is optional.

```bash
pnpm check                                   # whole repo (this is what gates builds)
pnpm check apps/web/src/app/core             # review one directory
pnpm check:fix libs/crypto/src/lib/keys.ts   # auto-fix one file
```

`pnpm check` (no path) gates `build:web`, `build:web:prod`, `build:server`, and `build:server:prod` — it runs first, so a format or lint error blocks the build. `bdeploy` builds through those same scripts, so a deploy is gated too.

**Style:** 3-space indent, 120 columns, single quotes, semicolons, trailing commas. JSON stays 2-space (nx/ng-managed). SCSS and YAML are 2-space with double quotes, and HTML templates are 2-space (Prettier, see above). Excluded: `**/*.html`, `**/*.svg`, `pnpm-lock.yaml` and `pnpm-workspace.yaml` (pnpm writes them), `apps/server/assets/`, generated crux files.

**Rules deliberately disabled** (they fight this codebase's patterns — do not re-enable without cause):

| Rule | Why off |
|------|---------|
| `useImportType` | Angular constructor DI needs value imports; under `verbatimModuleSyntax` Biome's conversion erases injection tokens (`NG2003`) |
| `noTsIgnore` | Config-dependent suppressions (e.g. Node vs DOM `setInterval`) require `@ts-ignore`; `@ts-expect-error` errors when the suppressed error is absent in the current config |
| `useArrayLiterals` | `new Array()` → `[]` infers `never[]` on untyped class fields |
| `useLiteralKeys` | `apps/web/tsconfig.json` sets `noPropertyAccessFromIndexSignature`, which *requires* bracket access on index-signature types (`TS4111`) |
| `noNonNullAssertion` | House style: deliberate `!` non-null assertions |
| `noImportantStyles` | Each `!important` overrides styles the app doesn't control: Angular Material internals, a third-party component, or (in the print layout) every component's styles |
| `useDomNodeTextContent` (e2e only) | Playwright's `Locator.innerText()` returns the rendered text that e2e assertions check; the rule is meant for DOM nodes |

`noExplicitAny` is enforced. Lambda handlers use real `@types/aws-lambda` types (`APIGatewayProxyEventV2`, `Context`, `APIGatewayProxyStructuredResultV2`); the few remaining `any` uses carry an inline `biome-ignore` naming the reason (yargs' dynamically-built argv, arbitrary JSON request/response bodies, untrusted `JSON.parse` output).

### Type checking

`tsc --noEmit` runs as the first step of the `server` and `cli` build targets — esbuild only transpiles, so without it a type error would ship silently. `build:web` type-checks through the Angular compiler. Type-check a project directly with:

```bash
pnpm exec tsc --noEmit -p apps/server/tsconfig.json   # src + spec
pnpm exec tsc --noEmit -p apps/cli/tsconfig.json
```

### Serve Commands

| What | pnpm script |
|------|------------|
| Serve web locally (HTTPS, all interfaces) | `pnpm serve` |

### Test Commands

| What | pnpm script | Direct Nx equivalent | Notes |
|------|------------|---------------------|-------|
| **All unit tests** | `pnpm test` | | *runs test:web, test:server, test:libs, test:cli* |
| All unit tests (chromium + webkit) | `pnpm test:most` | | *runs test:web:most, test:server, test:libs:most, test:cli* |
| All unit tests (all browsers) | `pnpm test:all` | | *runs test:web:all, test:server, test:libs:all, test:cli* |
| Web unit tests (chromium) | `pnpm test:web` | `pnpm nx test web` | |
| Web unit tests (watch mode) | `pnpm test:web:watch` | `pnpm nx test web --watch` | |
| Web unit tests (chromium + webkit) | `pnpm test:web:most` | `pnpm nx test web --runnerConfig=apps/web/vitest-most.config.ts` | |
| Web unit tests (all browsers) | `pnpm test:web:all` | `pnpm nx test web --runnerConfig=apps/web/vitest-all.config.ts` | |
| Web E2E tests (local) | `pnpm test:e2e` | | *Playwright; starts and stops its own dev server, so port 4200 must be free* |
| Web E2E tests (prod) | `pnpm test:e2e:prod` | | *Playwright against quickcrypt.org* |
| Web heap secret scans (local) | `pnpm test:secrets` | | *Playwright, Chromium only; scans the page's memory for secrets after each operation. Serves the optimized `test` build, because the dev build keeps destroyed views reachable and the scans report them as leaks. Runs one test at a time, because parallel scans exhaust memory on a small VM. Port 4200 must be free* |
| Web heap secret scans (prod) | `pnpm test:secrets:prod` | | *Playwright against quickcrypt.org; creates and deletes two test accounts* |
| API full fuzz tests (test) | `pnpm test:fuzz` | | *Vitest against test.quickcrypt.org (`QC_FULL_FUZZ=true`); the small fuzz also runs in every `pnpm test:server`* |
| API full fuzz tests (prod) | `pnpm test:fuzz:prod` | | *Vitest against quickcrypt.org* |
| API penetration tests (test) | `pnpm test:pentest` | | *Vitest against test.quickcrypt.org only (`QC_PENTEST=true`); sends attack requests at throwaway accounts and the e2e keeper accounts; under a minute; skipped in `pnpm test:server`* |
| Server unit tests | `pnpm test:server` | `pnpm nx test server` | |
| Server unit tests (prod) | `pnpm test:server:prod` | `pnpm nx test-prod server` | |
| Lint e2e specs | `pnpm lint:e2e` | | *ESLint `playwright/missing-playwright-await`; also runs first in `build:web` and `build:web:prod`* |
| All library unit tests | `pnpm test:libs` | | *runs test:libs:crypto, test:libs:api* |
| Crypto library unit tests | `pnpm test:libs:crypto` | `pnpm nx test crypto` | |
| API library unit tests | `pnpm test:libs:api` | `pnpm nx test api` | |
| Library unit tests (Node + chromium + webkit) | `pnpm test:libs:most` | `pnpm nx test crypto -c most`, `pnpm nx test api -c most` | *runs test:libs in Node, then each library's specs in the browsers; specs that need Node APIs or a mock that fails on first import are excluded in that library's `vitest-most.config.ts`* |
| Library unit tests (Node + all browsers) | `pnpm test:libs:all` | `pnpm nx test crypto -c all`, `pnpm nx test api -c all` | *same as test:libs:most, adding Firefox; exclusions in `vitest-all.config.ts`* |
| CLI unit tests | `pnpm test:cli` | `pnpm nx test cli` | |
| ProVerif protocol models | `pnpm verify:proverif` | | *needs ProVerif 2.05 from opam; not in any aggregate. See [`formal/proverif/README.md`](formal/proverif/README.md)* |
| TLA+ server state models | `pnpm verify:tlaplus` | | *needs a Java 11+ runtime; downloads the TLA+ tools jar into `~/.cache/qcrypt/` once; not in any aggregate. See [`formal/tlaplus/README.md`](formal/tlaplus/README.md)* |

> **Note:** Every `test:*:prod` script first asks whether the prod WAF `APIRateLimit` rule is set to Count, because a blocking rule fails many prod tests, and reminds you to set it back to Block when the run ends. Pipe the answer to run one non-interactively: `echo y | pnpm test:server:prod`. With `CI` set, it does not ask.
> **Note:** When passing flags through `nx`, use camelCase for config options (e.g., `--runnerConfig=` not `--runner-config`).
> **Note:** To run specific test files, use `--include`.
>   - For `test:web` (Angular builder), `--include` expects a file glob. You must use the `**/` prefix to find nested files. Example: `pnpm test:web -- --include='**/keystore.service.spec.ts'`
>   - **Do not use the `--` form with `test:web:all` or `test:web:most`.** Those scripts pass their own `--runnerConfig`, and adding `-- --include=...` makes nx resolve the command without it, so only chromium runs while the output still looks normal. Call the target directly so both flags survive: `pnpm exec nx test web --runnerConfig=apps/web/vitest-all.config.ts --include='**/keystore.service.spec.ts'`. Confirm it worked by the file and test counts tripling (one instance per browser).
>   - For `test:e2e` which runs playwrigth you and pass any valid playwright filters. For matching specific regex of the test name use `-g`. Example: `pnpm test:e2e -g "sign in logs out tabs"`
>   - For other projects (`test:libs`, `test:server`, `test:cli`), they invoke Vitest directly, which uses string/regex matching. **Do not use the `**/` prefix** for these. Example: `pnpm test:libs -- --include=ciphers.spec.ts`
> **Note:** To run specific tests by **name** (the `describe`/`it` text, matched as a regex against the full suite + test name), the flag differs per runner:
>   - For `test:web` (Angular builder), use `--filter`. Example: `pnpm test:web -- --include='**/prf.spec.ts' --filter="PRF_SALT is 32 bytes"`
>   - For the Vitest projects (`test:server`, `test:cli`, `test:libs:crypto`, `test:libs:api`), use `--name` (a placeholder each `nx test` target forwards to Vitest's `-t`). Example: `pnpm test:server -- --name="should reject manipulated csrf"` (combine with `--include` to also scope the file). **Do not use `-t`** through these wrappers — nx claims `-t` as its own `--targets` flag, so it never reaches Vitest. `-t` works only when calling Vitest directly: `pnpm exec vitest run --config apps/server/vitest.config.ts nonprf.spec.ts -t "manipulated csrf"`.
>   - For `test:e2e` (Playwright), use `-g` (see the file-filter note above).
> **Note:** A passing `test:e2e` run shows no browser console output. The `testWithAuth` fixture collects `console.error` and uncaught page errors but prints them only for failing tests. Set `QC_E2E_BROWSER_ERRORS=all` to print them for passing tests too, along with `console.warn`: `QC_E2E_BROWSER_ERRORS=all pnpm test:e2e --reporter=list`. Use it for change-detection or lifecycle work, and compare against the same run on `main`, since several tests trigger errors on purpose. Specs written with plain `test` rather than `testWithAuth` are not covered.
> **Note:** When Nx detects an AI agent from the environment (for example `AI_AGENT` or `CLAUDECODE`), the Nx-run test scripts print only task counts and, for a failed task, the path of its full log. Set `NX_DEFAULT_OUTPUT_STYLE=static-failures-only` to print a failing task's output inline, or `static` to print every task's output: `NX_DEFAULT_OUTPUT_STYLE=static pnpm test:server`. Passing `--output-style` after `--` does not work, because the `--` forwards it to the test runner instead of Nx.

### Test Vector Commands

Pinned vectors are produced by generators in `apps/web/scripts/` and live inside
`// BEGIN GENERATED: v<ver>:<name>` / `// END GENERATED: v<ver>:<name>` markers in the spec
files. Each generator prints its blocks and only edits a spec when given `--write`.

| What | pnpm script | Writes to | Blocks |
|------|------------|-----------|--------|
| Cipher text vectors | `pnpm vectors:ciphers` | `libs/crypto/src/lib/ciphers.spec.ts` | 6 |
| CipherService vectors | `pnpm vectors:ciphersvc` | `apps/web/src/app/services/cipher.service.spec.ts` | 11 |
| Key derivation vectors | `pnpm vectors:keys` | `libs/crypto/src/lib/keys.spec.ts` | 8 |

| Flag | Effect |
|------|--------|
| *(none)* | Print the blocks to stdout, change nothing |
| `--write` | Replace every marked region of the target spec |
| `--write --only <name> [<name> ...]` | Replace only the named regions |

> **Note:** Splicing matches on block **name**, never position. Generator order and spec order
> differ — `vectors:keys` emits PWD-single, PWD-multi, Master-single, Master-multi while the spec
> interleaves them — so a positional splice would write the wrong vectors and still compile.
> **Note:** A generated block with no marked region, or a marked region no generator fills, aborts
> the write. Stale vectors normally still pass their tests, so a silent skip could hide for months.
> **Note:** `vectors:keys` is deterministic: it derives from fixed salt/IV constants and never
> encrypts, so `--write` is a no-op unless a derivation actually changed. `vectors:ciphers` and
> `vectors:ciphersvc` encrypt with a fresh salt and IV per run, so every `--write` rewrites all of
> their vectors — use `--only` to avoid that churn.
> **Note:** `--write` formats the spec with Biome itself, so no follow up command is needed. It
> warns rather than failing if Biome cannot be run, since the vectors are already written by then.
> **Note:** Region names carry the protocol version, so raising `CURRENT_VERSION` cannot overwrite
> an older version's pinned vectors — those are what prove old cipher data still decodes. On the
> first `--write` after a version bump, each new block opens its own region immediately after the
> newest region sharing its base name, and the older regions are left alone. A block whose base
> name has no region at any version aborts the write, since there is nothing to infer a location
> from; add that `BEGIN`/`END` pair by hand.

### Deploy Commands

Both apps deploy through wrapper shell scripts (`apps/<app>/scripts/deploy.sh`) that invoke matching `deploy.mjs` orchestrators. The wrappers handle the SSO liveness probe, env-var resolution, and per-subcommand defaults; the .mjs files do the AWS work via the `aws` CLI. Shared bash helpers live in `scripts/deploy-common.sh`.

| Command | Description |
|---------|-------------|
| `pnpm deploy:web [command] [flags]` | Defaults to `bdeploy` (build then upload) for web test AWS upload |
| `pnpm deploy:web:prod [command] [flags]` | Defaults to `bdeploy` (build then upload) for web prod AWS upload |
| `pnpm rollback:web:prod` | Shortcut for `pnpm deploy:web:prod rollback` |
| `pnpm deploy:server [command] [flags]` | Defaults to `bdeploy` (build then upload) for test server |
| `pnpm deploy:server:prod [command] [flags]` | Defaults to `bdeploy` (build then upload) for prod server |
| `pnpm rollback:server:prod` | Shortcut for `pnpm deploy:server:prod rollback` |

Examples:

```bash
pnpm deploy:web:prod bdeploy --comment "v1.2.3 hotfix"
pnpm deploy:server:prod info --print-limit 30
pnpm deploy:web:prod prune --expiration-days 7 --dry-run
```

Run any command with `--help` to see the full subcommand list and per-flag docs.

**Web commands (`apps/web/scripts/deploy.mjs`):** `bdeploy` (default), `deploy`, `rollback`, `bootstrap`, `manifest`, `leaks`, `info`, `expect`, `unexpect`, `prune`, `reset`.

**Server commands (`apps/server/scripts/deploy.mjs`):** `bdeploy` (default), `deploy`, `rollback`, `version <n>`, `info`.

`bdeploy` runs the project build then executes `deploy`. `info` is read-only and shows current state. The header docstring at the top of each `deploy.mjs` explains design rationale, retention semantics (web), and version/alias semantics (server).

#### Required Env Vars

| Var | CLI flag | Used by | Purpose |
|-----|----------|---------|---------|
| `QC_PROD_AWS_PROFILE` | `--profile` | web; server (with `--prod`) | AWS CLI profile for prod account |
| `QC_PROD_AWS_REGION` | `--region` | web; server (with `--prod`) | AWS region for prod account |
| `QC_PROD_LAMBDA` | `--lambda` | server (with `--prod`) | Lambda function name or ARN |
| `QC_PROD_BUCKET` | *(none — bucket is positional)* | web | S3 bucket name |
| `QC_TEST_AWS_PROFILE` | `--profile` | server (no `--prod`) | AWS CLI profile for test account |
| `QC_TEST_AWS_REGION` | `--region` | server (no `--prod`) | AWS region for test account |
| `QC_TEST_LAMBDA` | `--lambda` | server (no `--prod`) | Lambda function name or ARN |

The wrappers exit with a clear error when a required var is missing. The AWS CLI's own `AWS_PROFILE` / `AWS_REGION` env vars are intentionally never consulted — keeps the active account explicit and prevents an unrelated env from silently routing a deploy to the wrong account.

#### Optional Env Vars

| Var | CLI flag | Used by | Purpose |
|-----|----------|---------|---------|
| `QC_PROD_CF_DISTRIBUTION` | `--cf-distribution` | web | CloudFront distribution ID; when set, web deploys invalidate `/*` after upload. Pass `--cf-distribution ''` to suppress invalidation for a single run. |
| `QC_PROD_CHROME_PROFILE` | *(none — wrapper-only)* | web; server (with `--prod`) | Chrome profile directory name (e.g. `Default`, `Profile 3`) — when set, the wrapper prints a copy-pasteable `open -na "Google Chrome" ...` command alongside the SSO device-code URL so the right Identity Center user signs in |
| `QC_TEST_CHROME_PROFILE` | *(none — wrapper-only)* | server (no `--prod`) | Same as above, for the test SSO session |

#### Notable Behavior

- **`--comment`** — recorded in the deploy manifest (web `deployComment` field) or in `publish-version` / `update-alias` `Description` (server). Defaults to the latest git tag (`git describe --tags --abbrev=0`) when not passed; pass `--comment ''` to suppress the git-tag fallback for a single run. `info` surfaces the current value.
- **`--dry-run`** (alias `--dryrun`) — logs every mutating `aws` call as `[dry-run] aws ...` instead of executing it. Read-only AWS calls (manifest fetch, list-versions, etc.) still run so the diagnostic output is accurate.
- **Web cache headers** — a web deploy uploads every file as immutable for a year, except the files in `MUTABLE_FILES` in `apps/web/scripts/deploy.mjs`, which browsers recheck on each load. A file that changes under the same name must be in that list. Any other file needs a new name when its bytes change, or returning browsers keep the old copy. After adding an already deployed file to the list, deploy once with `--recachectl`: a deploy skips unchanged files, so that file would otherwise keep the header it was stored with.
- **Web requires `--prod <alias>`** — single-environment design. Pass any alias name; the value isn't currently used by the web `deploy.mjs` but is kept symmetric with the server.
- **Server `--prod <alias>`** — optional. Presence enables prod-mode (publish-version + alias bump); the value is the alias name to point at (typically `prod`). Without `--prod`, server deploy hits `$LATEST` only (test mode).
- **Server `--no-alias`** (prod-mode `deploy` / `bdeploy`) — publishes the version but leaves the alias pointing where it was, so prod traffic stays on the old code while the new version is reachable by number. Move the alias afterwards with `pnpm deploy:server:prod version <n>`. This is what a migration that must run before its own cutover needs.
- **Server `version <n>` vs `rollback`** — both only call `update-alias`. `version <n>` points the alias at a specific published version (validated against the function's versions); `rollback` takes no argument and moves back exactly one version from the current target.
- **Server `--min` / `--no-min`** (`bdeploy`) — forces a minified or unminified build. Omit it and the build script's per-mode default applies: minified for prod, unminified for test.

---

## 4. Upgrading Packages

| What | Command |
|------|---------|
| Check outdated | `pnpm outdated` |
| Upgrade interactively (pick & choose) | `pnpm update --interactive --latest` |
| Upgrade all to latest | `pnpm update --latest` |
| Upgrade a specific package | `pnpm update <package> --latest` |
| **Upgrade Nx** (use Nx migrate tool) | `pnpm nx migrate <version> && pnpm install && pnpm nx migrate --run-migrations --if-exists --no-agentic` |
| **Upgrade pnpm** (rewrites the `packageManager` pin and its hash) | `corepack use pnpm@<version>` |

- `--latest` allows major version bumps; without it, pnpm stays within existing semver ranges.
- Always upgrade Nx via `nx migrate` rather than `pnpm update` — it runs code migrations that update config files and source code for breaking changes.
- `--no-agentic` is required. Otherwise Nx uses its migrate orchestrator, which wants a git commit per migration and stops on the default branch without applying anything.
- The migrations reformat the `nx.json` and `project.json` files they touch, since Prettier is deliberately absent, which fails `pnpm check`. Run `pnpm check:fix <file>` on each and review the diff.
- After any upgrade, run the appropriate `pnpm build:<target>` and `pnpm test:<target>` commands to verify nothing broke.

---

## 5. Shared Conventions

- **GitHub workflow:** All changes must be submitted as a GitHub pull request from a cloned repository.
- **AWS server resources:** The test API server at `https://test.quickcrypt.org` is intended only for those contributing to the Quick Crypt project. Unnecessary or excessive usage that drives up AWS costs will be blocked. Do not run invasive tests against the production API server.
- **Testing:** Any new feature or bug fix should be accompanied by corresponding unit or e2e tests to prevent regressions.
