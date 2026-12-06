---
title: Wasm ABI & SDKs
description: Language-agnostic WebAssembly ABI v1 (CBOR), the Rust alakir-sdk, and the @alchemy.run/alakir TypeScript/Effect provider.
---

Alakir exposes two SDK paths for building applications:
1. **WebAssembly (`wasm32-unknown-unknown`)** — using the Rust `alakir-sdk` or any language implementing the language-agnostic Wasm ABI v1 (CBOR).
2. **TypeScript / Effect (`@alchemy.run/alakir`)** — declarative Infrastructure-as-Effects provider and JS Worker runtime (`WorkerRuntime::Js`).

---

## Language-agnostic Wasm ABI v1 (CBOR)

Any language that compiles to `wasm32-unknown-unknown` (Rust, Zig, TinyGo, AssemblyScript, MoonBit, C) can build an Alakir SDK. Modules are instantiated with **zero host or WASI imports**.

### Required exports

| Export | Signature | Purpose |
|---|---|---|
| `memory` | `(memory ...)` | Linear memory shared for host ↔ guest buffer exchange |
| `alakir_alloc` | `(len: u32) -> ptr: u32` | Allocate `len` bytes for the host to write the input envelope |
| `alakir_step` | `(ptr: u32, len: u32) -> u64` | Decode `StepInput`, execute one transition, return `(out_ptr << 32) \| out_len` for `StepOutput` |
| `alakir_view` | `(ptr: u32, len: u32) -> u64` | Decode `ViewInput`, execute pure read, return `(out_ptr << 32) \| out_len` for `ViewOutput` |
| `alakir_abi_version` *(recommended)* | `() -> u32` | Return `1` for CBOR (RFC 8949). Omitting defaults to legacy `0` (JSON) |

Each invocation runs in a fresh `wasmtime::Store`, so guests do not need a `dealloc` export.

### Wire encoding (ABI v1)
- Encoded as **CBOR (RFC 8949)** maps with string field names.
- Binary fields (`state`, HTTP `body`, `payload`, `rng_seed`) use CBOR major-type-2 byte strings (zero integer-array bloat).
- Unknown map keys must be ignored for forward compatibility; omitted optional fields decode to empty/default values.

### Envelopes & messages

```text
StepInput  { class, state, msg, ctx: StepContext { now_ms, rng_seed, env, self_key } }
StepOutput { state, cmds: list<Cmd>, logs: list<LogEntry> }

ViewInput  { class, state, req: HttpRequest, ctx: ViewContext { now_ms, env, self_key } }
ViewOutput { response: HttpResponse?, logs: list<LogEntry> }

Msg = Http { req }
    | Call { from, call_id, payload }
    | Cast { from, payload }
    | Alarm { tag, fired_at_ms }
    | EffectResult { id, result: EffectOutput }

Cmd = ReplyHttp | ReplyCall
    | CallDo | CastDo
    | HttpFetch { ..., timeout_ms, detached }
    | QueryDb { id, db, branch, sql, params }
    | CasPut | CasGet | ReadAsset
    | AcquireLease | RenewLease | ReleaseLease
    | SetAlarm | CancelAlarm | DestroySelf
```

See `docs/architecture/wasm-abi.md` in the repository for the complete field-by-field schema.

---

## Rust SDK (`alakir-sdk`)

Implement `Actor` and wire your default Request Worker plus any Durable Object / Workflow classes with `export_worker!`:

```rust
use alakir_sdk::{Actor, Cmd, Ctx, HttpRequest, HttpResponse, Msg, ViewCtx, export_worker};

pub struct MyWorker;

impl Actor for MyWorker {
    type State = ();

    fn update(state: (), msg: Msg, ctx: &mut Ctx) -> ((), Vec<Cmd>) {
        match msg {
            Msg::Http(req) => {
                ctx.info(format!("req {}", ctx.uuid_v4()));
                (state, vec![Cmd::reply_http(req.id, HttpResponse::text(200, "ok"))])
            }
            _ => (state, vec![]),
        }
    }

    fn view(_state: &(), _req: HttpRequest, _ctx: &mut ViewCtx) -> Option<HttpResponse> {
        None
    }
}

export_worker! {
    default: MyWorker,
    classes: {}
}
```

---

## TypeScript / Alchemy SDK (`@alchemy.run/alakir`)

Alakir also ships an [Alchemy](https://alchemy.run) Infrastructure-as-Effects provider (`sdks/alchemy-alakir/`) and a JavaScript Worker runtime (`WorkerRuntime::Js` ObjectHost + `@alchemy.run/domain` support on DO shards):

```ts
import * as Alchemy from "alchemy";
import * as Alakir from "@alchemy.run/alakir";
import * as Effect from "effect/Effect";
import Api from "./src/api.ts";
import { ApiBanner, NotesDb, ObjectsWorker, TodoDomainWorker } from "./src/resources.ts";

export default Alchemy.Stack(
  "notes-app",
  {
    providers: Alakir.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const db = yield* NotesDb;
    const secret = yield* ApiBanner;
    const objects = yield* ObjectsWorker;
    const todoDomain = yield* TodoDomainWorker;
    const api = yield* Api;

    return { database: db.name, service: api.name, worker: objects.name };
  }),
);
```

See `examples/alchemy-effect/` in the repository for a full working stack.
