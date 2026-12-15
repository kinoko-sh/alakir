# Slice 02 — True Elm `Cmd<Msg>` SDK & Proc-Macros (`mcoll/sdk-02-elm-macros`)

## Goal
Replace raw `Msg`/`EffectOutput`/`u64`-ID boilerplate in Rust Durable Objects and Request Workers with True Elm `Cmd<Msg>`: one flat typed `Msg` enum, one pure `update(state, msg, ctx) -> (state, Cmd<Msg>)`, compile-time checked effect continuations, typed cross-DO `DoRef` handles, and zero-duplication `export_worker!` manifest emission.

## Changes

1. **`crates/alakir-sdk` (core Elm runtime — zero host imports):**
   - `ElmMsg` trait (`type Continuation: Serialize + DeserializeOwned`, `from_msg`, `from_effect`).
   - `ElmActor` trait (`type State: Default + Serialize + DeserializeOwned`, `type Msg: ElmMsg`, `fn update(state, msg, ctx) -> (state, Cmd<Self::Msg>)`, optional `view`).
   - `ElmEnvelope<S, C>` (`__alakir_elm_v1: true`, `state: S`, `next_id: u64`, `pending: BTreeMap<u64, C>`) managed transparently by `dispatch_elm_step` / `dispatch_elm_view` — 100% pure CBOR, survives hibernation & DST replay.
   - Typed `Cmd<M>` (`Cmd::none()`, `Cmd::all([...])`, `Cmd::set_alarm`, `Cmd::cancel_alarm`, `Cmd::cas_pin`, `Cmd::cas_unpin`, `Cmd::destroy_self`) + fluent effect builders on `Ctx`:
     - `ctx.db(name).query(sql)` / `.params([...])` / `.branch(b)` → `.then(M::on_...)` (`DbResult`)
     - `ctx.do_call::<D>(id, req)` / `.on_worker(w)` / `.timeout_ms(ms)` → `.then(...)` (`DoResult<D::Reply>`)
     - `ctx.do_cast::<D>(id, msg)`
     - `ctx.http_get(url)` / `ctx.http_post(url, body)` / `ctx.http(method, url)` → `.then(...)` or `.detached()` (`HttpResult`)
     - `ctx.cas_put(bytes)` / `ctx.cas_get(digest)` / `ctx.read_asset(path)` → `.then(...)`
     - `ctx.lease(name).acquire(...)` / `.renew(...)` / `.release(...)` → `.then(...)`
     - `ctx.stream(name).append(key, payload)` → `.then(...)`
     - `ctx.job(name).run(env)` → `.then(...)`
   - Typed `Reply<T>` (`reply.send(&val) -> Cmd<M>`) and `HttpReply` (`reply.text/json/html/status -> Cmd<M>`).
   - `DoRef` trait + `do_ref!` macro for sharing typed DO protocols across crates (e.g. `djinn-proto` → both Wasm worker and native Rust job).
   - `ElmTestHarness<A>` for ergonomic pure unit/property tests.
   - **Fuzzer SDK (`crates/alakir-sdk/src/fuzz.rs`):**
     - `WorldView::do_state::<S>(class, id)` transparently unwraps `ElmEnvelope` when present so `ElmActor`s work out of the box with `alakir fuzz`.
     - Add typed `WorldInject::cast::<D>(id, &msg)`, `WorldInject::call::<D>(id, call_id, &req)`, and `WorldInject::http_post(class, id, req_id, path, &body)` helpers.
2. **`crates/alakir-sdk-macros` (new workspace proc-macro crate, re-exported by `alakir-sdk`):**
   - `#[derive(alakir_sdk::Msg)]` supporting:
     - `#[http("GET /path/{param}")]` (exact + path params + optional `#[body]` JSON auto-decode with 400 on bad JSON), `#[http_fallback]`
     - `#[call]` (wrapped shared enum `(Query, Reply<Resp>)` or per-variant)
     - `#[cast]` (wrapped shared enum or per-variant)
     - `#[alarm("tag")]` and catch-all `#[alarm]`
     - `#[effect]` (generates `Msg::on_<variant>(...) -> Expect<Msg, ResultType>` with compile-time checked result type)
   - `#[alakir_sdk::actor]` attribute macro bridging `ElmActor` directly to `Actor` so `export_worker!` and `TestHarness` work uniformly.
3. **Upgraded `export_worker!`:**
   - Accepts `default`, `classes: { ... }`, `workflows: { ... }`, and `needs: { secrets, databases, jobs, streams, services, dos, cas, leases, egress }`.
   - Emits `alakir_manifest()` returning CBOR `WorkerManifest` alongside `alakir_abi_version`, `alakir_alloc`, `alakir_dealloc`, `alakir_step`, `alakir_view`.
   - Existing `export_worker! { default: ..., classes: { ... } }` call sites remain 100% source-compatible (and now automatically emit `alakir_manifest()` with their declared `classes`!).
4. **Verification:**
   - Add Elm reference actors (`ElmCounter`, `ElmEdge`) in `alakir-do-actors`, verify `wasm32-unknown-unknown` builds with zero host imports, deterministic replay PBTs, and E2E tests (including `alakir fuzz` with `ElmEnvelope` unwrapping).
