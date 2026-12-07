---
title: Alchemy Compatibility
description: Define, deploy, and run full TypeScript + Effect applications on Alakir using @alchemy.run/alakir.
---

Alakir ships a first-class **[Alchemy](https://alchemy.run) Infrastructure-as-Effects provider** (`@alchemy.run/alakir`) along with a native JavaScript Durable Object runtime (`WorkerRuntime::Js`) and bundled Bun support on Alakir NixOS nodes.

You can author your entire backend — HTTP services, Mini-Neon Postgres databases and preview branches, secrets, CAS blobs, TypeScript Durable Objects, and `@alchemy.run/domain` models — in TypeScript and Effect without writing Nix.

## How Alchemy maps onto Alakir

| Alchemy concept | Alakir primitive |
|---|---|
| `Alchemy.Stack` + `Stage` | First-class `app` and `environment` grouping in `/ui` and Core Raft |
| `Alakir.Service` | Bundled Bun HTTP service stored in S3 CAS and run as an isolated systemd unit (`DynamicUser`) |
| `Alakir.Database` / `Alakir.DatabaseBranch` | Mini-Neon Postgres database & O(1) copy-on-write preview branches |
| `Alakir.Secret` | AES-256-GCM encrypted Core Raft secret with SHA-256 change detection |
| `Alakir.Worker` | `WorkerRuntime::Js` (TypeScript `ObjectHost`) or `WorkerRuntime::Wasm` (`.wasm`) on RF=3 DO shards |
| Bindings (`ConnectDatabase`, `GetSecret`, `ReadWriteCas`, `CallDo`) | Auto-inferred **deny-by-default Capabilities** at deploy time → live `ALAKIR_SOCK` clients at runtime |
| `@alchemy.run/domain` (`DomainAlakir.layerDurableObjects`) | Aggregates, Views, Policies, and Projections hosted directly on Alakir DO shards |

## Setup

### 1. Environment variables

Point `@alchemy.run/alakir` at your cluster Control API and bearer token:

```bash
export ALAKIR_API="https://alakir.example.com"   # defaults to http://127.0.0.1:7400
export ALAKIR_TOKEN="$(alakir token --api)"
```

`Alakir.providers()` reads `ALAKIR_API` and `ALAKIR_TOKEN` automatically (or accepts an explicit `{ apiUrl, token }` override) and transparently retries transient `503`/`409` Raft leader elections with exponential backoff.

### 2. Dependencies

```json
{
  "dependencies": {
    "@alchemy.run/alakir": "workspace:*",
    "@alchemy.run/domain": "2.0.0-beta.88",
    "@effect/platform-bun": "~4.2.0",
    "alchemy": "2.0.0-beta.88",
    "effect": "~4.2.0"
  }
}
```

### 3. Define a stack (`alchemy.run.ts`)

```ts
import * as Alchemy from "alchemy";
import { Stage } from "alchemy/Stage";
import * as Alakir from "@alchemy.run/alakir";
import * as Effect from "effect/Effect";
import Api from "./src/api.ts";
import {
  ApiBanner,
  isPreviewStage,
  NotesBranch,
  NotesDb,
  ObjectsWorker,
  TodoDomainWorker,
} from "./src/resources.ts";

export default Alchemy.Stack(
  "notes-app",
  {
    providers: Alakir.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const stage = yield* Stage;
    const preview = isPreviewStage(stage);

    const dbInfo = preview
      ? yield* NotesBranch.pipe(
          Effect.map((b) => ({ database: b.database, branch: b.name })),
        )
      : yield* NotesDb.pipe(
          Effect.map((d) => ({ database: d.name, branch: "main" })),
        );

    const secret = yield* ApiBanner;
    const objects = yield* ObjectsWorker;
    const todoDomain = yield* TodoDomainWorker;
    const api = yield* Api;

    return {
      stage,
      database: dbInfo.database,
      branch: dbInfo.branch,
      secret: secret.name,
      objectsWorker: objects.name,
      todoDomainWorker: todoDomain.name,
      service: api.name,
      url: api.url,
    };
  }),
);
```

### 4. Plan, deploy, and destroy

```bash
alchemy plan
alchemy deploy --yes
alchemy destroy --yes
```

Deploy an isolated preview stage (which forks an O(1) Mini-Neon branch instead of touching `main`):

```bash
alchemy deploy --stage pr-42 --yes
alchemy destroy --stage pr-42 --yes
```

See `examples/alchemy-effect/` in the repository for the complete runnable app, and `sdks/alchemy-alakir/test/provider.test.ts` for the end-to-end lifecycle test against a live `alakir daemon`.

## Next steps

- **[Resources & Bindings](/docs/alchemy/resources/)** — full reference for `Database`, `DatabaseBranch`, `Secret`, `Worker`, `Service`, and capability bindings.
- **[JS Durable Objects & `@alchemy.run/domain`](/docs/alchemy/durable-objects/)** — run TypeScript `ObjectHost` actors, durable callbacks, and `@alchemy.run/domain` models natively on Alakir DO shards.
