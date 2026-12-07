# Alakir Rust SDK & Declarative Flake Ergonomics — Stack Plan

Eliminates boilerplate and code↔flake duplication across Alakir Rust/Wasm apps (`djinn`, `conclave`, `alakir-do-actors`) while enforcing one core separation:

> **The code explains what it needs; the flake defines what it gets.**

One compiled `.wasm` binary declares its exported Durable Object / Workflow classes and logical resource requirements via a pure `alakir_manifest()` export, and deploys unchanged into arbitrary environments (`prod`, `dev`, `pr-42`) where `flake.nix` binds concrete domains, secrets, databases, jobs, streams, and capability limits.

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/sdk-00-plan` | Stack plan & per-slice specs (`docs/sdk/`). |
| 01 | `mcoll/sdk-01-manifest-bindings` | `StepContext.worker` / `ViewContext.worker`, optional `alakir_manifest()` Wasm ABI export (`WorkerManifest` + `ResourceNeeds`), logical→physical `ResourceBindings` on `WorkerSpec` (resolved in `do_runtime` before capability checks), pure `validate_manifest_against_spec()` + PBTs, `alakir deploy` auto-discovering `do_classes` + fail-closed contract check + `--env <name>`. |
| 02 | `mcoll/sdk-02-elm-macros` | True Elm `Cmd<Msg>` + `ElmActor` + `DoRef` + typed `Reply<T>` / `HttpReply` + transparent CBOR `ElmEnvelope` in `alakir-sdk`, new `alakir-sdk-macros` proc-macro crate (`#[derive(Msg)]`, `#[actor]`), upgraded `export_worker!` with `workflows` + `needs` + `alakir_manifest()`, `fuzz::WorldView::do_state` Elm-envelope unwrapping + typed `WorldInject` helpers, and reference Elm actors + E2E tests. |
| 03 | `mcoll/sdk-03-nix-mkflake` | Factored `nix/lib.nix` exposing `alakir.mkFlake` (`rust.{wasm, bins}`, `app` / `env`, `ci.{deploy, fuzz}`) and ergonomic `lib.alakir` shorthands (`wasm`, `routes`, `healthcheck`, `secrets`, `databases`, `jobs`, `streams`, `dos`, default `exec`), arbitrary `alakirEnv.<system>` support, plus updated `docs/architecture/`, `PROPERTIES.md`, and `site/` docs. |
