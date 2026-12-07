# Slice 03 — Declarative `alakir.mkFlake` & Docs (`mcoll/sdk-03-nix-mkflake`)

## Goal
Turn 200–365 line copy-pasted app `flake.nix` files (`djinn`, `conclave`) into ~40–60 line declarative manifests where build, app bindings, arbitrary environments, CI checks, fuzz suites, and CD effects are immediately obvious.

## Changes

1. **`nix/lib.nix` (imported and re-exported by `flake.nix` as `lib.alakir`, `lib.mkFlake`, and top-level `mkFlake`):**
   - **Ergonomic `lib.alakir` shorthands (100% backward-compatible with existing verbose forms):**
     - `routes`: accepts strings (`"djinn.dziban.net/"`, `"djinn.dziban.net/rooms=Room"`) or full attrsets.
     - `healthcheck`: accepts path string (`"/healthz"`) or full attrset.
     - `secrets`: attrset `{ VAR = "cluster/secret"; }` auto-populates both `secret_env` and `capabilities.secrets` (list of secret names continues working for systemd `LoadCredential=`).
     - `databases`: list `["djinn"]` or binding map `{ main = "djinn-pr-42"; }` auto-populates `bindings.databases`, `databases`, and `capabilities.databases`.
     - `jobs` / `streams` / `services`: list or binding map auto-populating `bindings.*` and `capabilities.*`.
     - `dos`: accepts shorthand strings (`"Session"`, `"djinn/Session"`, `"djinn/Catalog:call"`) or binding maps (`{ catalog = "djinn/Catalog:call"; }`) or full attrsets.
     - `mkWorker`: accepts `wasm = drv` (resolves `${drv}/lib/*.wasm` or explicit `wasm_path`); `do_classes` optional (auto-discovered from Wasm manifest).
     - `mkService` / `mkJob`: `exec` defaults to `[ "bin/<package.pname or mainProgram>" ]`.
   - **`alakir.mkFlake` single entrypoint:**
     - `rust`: `{ extraFiles ? [], wasm ? {}, bins ? {}, toolchain ? ... }` — handles `systems`, `rust-overlay`, `crane`, `wasm32-unknown-unknown`, shared `cargoArtifacts`, `symlinkJoin` + `makeWrapper` (`runtimeDeps` + `SSL_CERT_FILE`), and auto-generates `checks.{fmt, clippy, tests}` + built derivations.
     - `app = { pkgs, build, ... }: { ... }` OR `env = { name, pkgs, build, ... }: { ... }` (with `defaultEnv ? "prod"`):
       - Exposes `alakir.<system>.default` (for `defaultEnv`) and `alakirEnv.<system>` (`name: ...` pure function for `alakir deploy --env <name>`).
     - `ci`:
       - `ci.deploy = { branch ? "main", env ? defaultEnv, healthUrl ? null, tokenSecret, api ? "127.0.0.1:7400", ... }` → generates `packages.<sys>.deploy`, `checks.<sys>.deploy`, and `alakirCi.effects`.
       - `ci.fuzz = [ { name, wasm, time ? "15s", timeLimit ? "30s", seed ? 1, ... } ]` → generates `alakirCi.fuzzSuites` wired to the built wasm check.
2. **Documentation & Properties:**
   - Update `docs/architecture/wasm-abi.md` (`StepContext.worker`, `alakir_manifest()`).
   - Update `docs/architecture/workloads-and-capabilities.md` (manifest needs contract, logical `bindings`, `alakir.mkFlake`, `--env`).
   - Update `PROPERTIES.md` with manifest fail-closed and binding-isolation invariants.
   - Update `site/src/content/docs/docs/{workloads/apps.md,primitives/durable-objects.md,reference/nix-api.md}`.
3. **Verification:**
   - Evaluate sample `mkFlake` fixtures (single-app + multi-env `prod`/`pr-42` + `ci.deploy` + `ci.fuzz`) via `nix eval --json` to verify exact JSON output matches `AppDeployRequest`, `WorkerSpec`, `alakirCi.effects`, and `alakirCi.fuzzSuites`.
