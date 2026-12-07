---
title: Resources & Bindings
description: Reference for @alchemy.run/alakir resources (Database, DatabaseBranch, Secret, Worker, Service) and capability-aware runtime bindings.
---

`Alakir.providers()` registers five Alchemy resource providers and four capability-aware runtime bindings that bridge deploy-time capability declaration and runtime `ALAKIR_SOCK` access.

## Resources

### `Alakir.Database` & `Alakir.DatabaseBranch`

Provision a Mini-Neon Postgres database, or fork an O(1) copy-on-write branch per Alchemy stage:

```ts
import * as Alakir from "@alchemy.run/alakir";

export const NotesDb = Alakir.Database("notes", {
  name: "notes",          // optional; defaults to logical ID
  idleSuspendMs: 60_000,  // optional scale-to-zero timeout (ms)
});

// Fork a CoW branch named after the current Alchemy Stage (e.g. `pr-42`)
export const NotesBranch = Alakir.DatabaseBranch("notes-branch", {
  database: "notes",      // database to fork from
  parent: "main",         // defaults to "main"
  // name?: string        // defaults to sanitized Alchemy Stage
  // forkLsn?: number     // optional historical LSN
});
```

- `Alakir.Database` outputs `{ name, vip, port }`.
- `Alakir.DatabaseBranch` outputs `{ database, name, parent, forkLsn }`. Destroying a preview stage deletes only the leaf branch without touching the parent database.

### `Alakir.Secret`

Creates and updates an AES-256-GCM encrypted secret in Core Raft, diffing by SHA-256 hash:

```ts
import * as Redacted from "effect/Redacted";

export const ApiBanner = Alakir.Secret("api-banner", {
  // name?: string  (defaults to `<stack>-<stage>-<id>`)
  value: Redacted.make(process.env.API_BANNER ?? "hello"),
});
```

Outputs `{ name, sha256 }`.

### `Alakir.Worker`

Hosts either a **TypeScript `ObjectHost` worker** (`main` → `runtime: "js"`) or a **compiled Rust/Wasm worker** (`wasm` → `runtime: "wasm"`) on Alakir's RF=3 DO shards:

```ts
// TypeScript ObjectHost Durable Object worker (bundled and uploaded to CAS)
export const ObjectsWorker = Alakir.Worker("notes-objects", {
  main: new URL("./objects.ts", import.meta.url).href,
  doClasses: ["NoteCounter"],
});

// Or a compiled wasm32-unknown-unknown binary
export const WasmWorker = Alakir.Worker("ledger", {
  wasm: "./target/wasm32-unknown-unknown/release/ledger.wasm",
  doClasses: [{ name: "BankAccount", idleHibernateMs: 30_000 }],
});
```

| Prop | Type | Description |
|---|---|---|
| `name` | `string?` | Logical worker name (defaults to `<stack>-<stage>-<id>`) |
| `main` | `string?` | TypeScript entrypoint (`runtime: "js"`), bundled with `@alchemy.run/alakir/WorkerBootstrap` |
| `handler` | `string?` | Named export from `main` (defaults to `"default"`) |
| `wasm` | `string?` | Path to `.wasm` binary (`runtime: "wasm"`) |
| `doClasses` | `(string \| { name, idleHibernateMs?, workflow? })[]?` | Exported Durable Object / Workflow classes |
| `routes` | `{ host, pathPrefix?, doClass? }[]?` | Optional HTTP routes |
| `env`, `capabilities` | — | Optional environment variables and explicit capabilities |

Outputs `{ name, runtime, generation, digest, app, environment }`.

### `Alakir.Service`

Bundles a TypeScript HTTP service with `@alchemy.run/alakir/Bootstrap`, uploads the bundle to Alakir CAS, and deploys it as an isolated Bun-backed Alakir service:

```ts
import * as Alakir from "@alchemy.run/alakir";
import * as Effect from "effect/Effect";
import { HttpServerRequest } from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";
import { ApiBanner, NotesDb, ObjectsWorker } from "./resources.ts";

export default class Api extends Alakir.Service<Api>()(
  "Api",
  {
    main: import.meta.url,
    replicas: 2,
    routes: [{ host: "notes.example.com", pathPrefix: "/" }],
    healthcheck: { path: "/health" },
    resources: { memoryMb: 256, cpuMillicores: 250 },
  },
  Effect.gen(function* () {
    // Construction phase:
    // - At deploy time: registers deny-by-default Capabilities on the service.
    // - At runtime: returns live clients backed by ALAKIR_SOCK.
    const db = yield* Alakir.ConnectDatabase(NotesDb);
    const cas = yield* Alakir.ReadWriteCas();
    const banner = yield* Alakir.GetSecret(ApiBanner);
    const counter = yield* Alakir.CallDo(ObjectsWorker, "NoteCounter");

    return {
      fetch: Effect.gen(function* () {
        const req = yield* HttpServerRequest;
        const url = new URL(req.url, "http://notes.local");

        if (req.method === "GET" && url.pathname === "/health") {
          return yield* HttpServerResponse.json({
            ok: true,
            branch: db.branch,
            banner: yield* banner.value,
          });
        }

        if (req.method === "GET" && url.pathname === "/stats") {
          const live = yield* counter.rpc("global", "stats");
          const snap = yield* counter.view("global");
          return yield* HttpServerResponse.json({
            lsn: live.lsn,
            stats: live.value,
            view: snap.value,
          });
        }

        if (req.method === "POST" && url.pathname === "/notes") {
          const body = (yield* req.json) as { id: number; text: string };
          const stored = yield* cas.put(new TextEncoder().encode(body.text));
          yield* db.sql(`INSERT INTO notes (id, digest) VALUES (${body.id}, '${stored.digest}')`);
          const res = yield* counter.rpc<{ count: number }>("global", "record", body.id);
          return yield* HttpServerResponse.json({ digest: stored.digest, count: res.value.count });
        }

        return HttpServerResponse.text("not found", { status: 404 });
      }).pipe(Effect.orDie),
    };
  }),
) {}
```

`Alakir.Service` outputs `{ name, generation, bundleDigest, hosts, url, capabilities, app, environment }`.

---

## Capability-aware runtime bindings

Every binding below automatically declares the exact least-privilege capability on the enclosing `Alakir.Service` during `alchemy deploy`, and speaks over the allocation's identity-bound `ALAKIR_SOCK` at runtime:

| Binding | Capability granted | Runtime client |
|---|---|---|
| `Alakir.ConnectDatabase(db \| branch)` | `databases: [dbName]` | `{ database, branch, sql(query) }` |
| `Alakir.GetSecret(secret)` | `secrets: [secretName]` | `{ name, value: Effect<string> }` |
| `Alakir.ReadOnlyCas()` | `cas: ["read"]` | `{ get(digest) }` |
| `Alakir.ReadWriteCas()` | `cas: ["read", "write"]` | `{ get(digest), put(bytes) }` |
| `Alakir.CallDo(worker, className)` | `dos: [{ worker, class, ops: ["call", "cast"] }]` | `{ call, cast, rpc, view }` |

:::tip[Seamless preview stage branching]
Because `Alakir.ConnectDatabase` accepts either an `Alakir.Database` or an `Alakir.DatabaseBranch`, your service handler code stays identical between production (`main`) and preview stages (`pr-42`):

```ts
const db = isPreviewStage(stage)
  ? yield* Alakir.ConnectDatabase(NotesBranch)
  : yield* Alakir.ConnectDatabase(NotesDb);
```
:::
