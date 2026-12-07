---
title: JS Durable Objects & Domain
description: Run TypeScript Alchemy ObjectHost actors, durable callbacks, and @alchemy.run/domain models natively on Alakir RF=3 DO Shards.
---

Alakir's Durable Object runtime supports **`WorkerRuntime::Js`** alongside WebAssembly (`wasm32-unknown-unknown`). TypeScript actors written against Alchemy's portable `ObjectHost` and `@alchemy.run/domain` APIs run natively on Alakir's **8 RF=3 DO Shards**, sharing the exact same 4 KiB Mini-Neon page storage, S3 hibernation, lock-free `view()`, and durable alarms as Rust Elm-Wasm actors.

## TypeScript `ObjectHost` Durable Objects

Export a worker with `Alakir.defineObjectWorker(...)` and declare classes via Alchemy's `ObjectHost` and `ObjectState`:

```ts
import * as Alakir from "@alchemy.run/alakir";
import { makeCallback } from "alchemy/Callback";
import { ObjectHost, ObjectState } from "alchemy/Workers/ObjectHost";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";

export default Alakir.defineObjectWorker(
  Effect.gen(function* () {
    const host = yield* ObjectHost;

    yield* host.declare(
      "NoteCounter",
      Effect.gen(function* () {
        const { storage } = yield* ObjectState;

        // Backed by Alakir's durable Cmd::SetAlarm / Msg::Alarm
        const onAudit = yield* makeCallback(
          "audit",
          Effect.fn(function* ({ noteId }: { readonly noteId: number }) {
            const audits = (yield* storage.get<number>("auditCount")) ?? 0;
            yield* storage.put({ auditCount: audits + 1, lastAuditedNote: noteId });
          }),
        );

        return {
          record: (noteId: number) =>
            Effect.gen(function* () {
              // Deterministic Clock pinned to Alakir's ctx.now_ms
              const nowMs = yield* Clock.currentTimeMillis;
              const next = yield* storage.transaction(
                Effect.gen(function* () {
                  const prev = (yield* storage.get<number>("count")) ?? 0;
                  const updated = prev + 1;
                  yield* storage.put({ count: updated, lastNoteId: noteId, updatedAtMs: nowMs });
                  return updated;
                }),
              );
              yield* onAudit.schedule("latest", {
                after: "250 millis",
                payload: { noteId },
              });
              return { count: next, lastNoteId: noteId, updatedAtMs: nowMs };
            }),

          stats: () =>
            Effect.gen(function* () {
              return {
                count: (yield* storage.get<number>("count")) ?? 0,
                auditCount: (yield* storage.get<number>("auditCount")) ?? 0,
              };
            }),
        };
      }),
    );
  }),
);
```

### How `ObjectHost` maps to Alakir DO Shards

- **`ObjectState.storage` (`get` / `put` / `delete` / `list` / `transaction`)**: Serialized into actor state and committed atomically as **4 KiB Mini-Neon page diffs** on the owning RF=3 DO shard (`RPO = 0`).
- **`makeCallback(...).schedule(...)`**: Translated directly into Alakir's durable **`Cmd::SetAlarm`** / **`Msg::Alarm`**, waking hibernated actors automatically across node restarts.
- **`Clock.currentTimeMillis`**: Pinned to Alakir's deterministic host-supplied `ctx.now_ms`.
- **Hibernation & `view()`**: Idle JS DOs flush to S3 and evict from RAM just like Wasm DOs; `counter.view(id, lsn?)` reads snapshots lock-free with zero Raft writes.

## Hosting `@alchemy.run/domain` models

`@alchemy.run/alakir/Domain` provides `DomainAlakir.layerDurableObjects()` — the direct Alakir equivalent of `DomainCloudflare.layerDurableObjects()` and `DomainRivet.layerDurableObjects()`.

Any `@alchemy.run/domain` model (Aggregates, Views, Policies, Projections) runs unchanged on Alakir DO shards:

### 1. Register the domain worker (`resources.ts`)

```ts
import * as Alakir from "@alchemy.run/alakir";

export const TodoDomainWorker = Alakir.Worker("todo-domain", {
  main: new URL("./domainWorker.ts", import.meta.url).href,
  doClasses: [Alakir.OBJECT_HOST_CLASS],
});
```

### 2. Host the domain model (`domainWorker.ts`)

```ts
import * as DomainAlakir from "@alchemy.run/alakir/Domain";
import * as Layer from "effect/Layer";
import { TodoModel } from "./domain.ts";

export default TodoModel.layer(Layer.empty).pipe(
  Layer.provide(DomainAlakir.layerDurableObjects()),
);
```

### 3. Call aggregates and views from a service (`api.ts`)

Provide `DomainAlakir.layerDurableObjects()` backed by `Alakir.layerObjectHost(TodoDomainWorker)`:

```ts
import * as Alakir from "@alchemy.run/alakir";
import * as DomainAlakir from "@alchemy.run/alakir/Domain";
import * as Layer from "effect/Layer";
import { CompleteTodo, CreateTodo, Todo, TodoModel, TodoSummary } from "./domain.ts";
import { TodoDomainWorker } from "./resources.ts";

const TodoModelClientLive = TodoModel.layer(Layer.empty).pipe(
  Layer.provide(DomainAlakir.layerDurableObjects()),
  Layer.provide(Alakir.layerObjectHost(TodoDomainWorker)),
);
```

Inside your `Alakir.Service` effect (with `.pipe(Effect.provide(TodoModelClientLive))`), yield your aggregates and views directly (`yield* Todo`, `yield* TodoSummary`) — capabilities (`dos` `call`/`cast` on `TodoDomainWorker`) are wired automatically.

## Interoperability with Rust Wasm DOs

`Alakir.CallDo(worker, className)` works uniformly against **both** runtimes:

- Use `client.rpc(id, method, ...args)` for typed JSON RPC into TypeScript `ObjectHost` DOs.
- Use `client.call(id, bytes, timeoutMs?)` and `client.cast(id, bytes)` for raw Elixir-style calls into Rust `alakir-sdk` Elm-Wasm DOs.
- Use `client.view(id, lsn?)` for lock-free snapshot reads on either runtime.
