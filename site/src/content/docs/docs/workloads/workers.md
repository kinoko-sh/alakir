---
title: Workers
description: Run stateless multi-turn Elm-Wasm edge handlers and serve static asset trees from S3 CAS.
---

Request Workers are lightweight, sandboxed WebAssembly modules (`wasm32-unknown-unknown`) that handle HTTP requests at the edge with **zero Raft writes per request**.

## How Request Workers execute

Every incoming HTTP request starts a fresh, ephemeral in-memory Elm loop inside `wasmtime`:

```text
HTTP Request ──► Msg::Http ──► alakir_step() ──► [Cmd::QueryDb, Cmd::CallDo, Cmd::ReadAsset, ...]
                                    ▲                                      │
                                    └────────── Msg::EffectResult ─────────┘
                                                      │
                                              Cmd::ReplyHttp ──► HTTP Response
```

- **Multi-turn fan-out:** A single request can emit multiple commands in parallel (for example: query Postgres, call a Durable Object, read a static asset, and fetch an upstream API), collect their `Msg::EffectResult`s in ephemeral state, and reply once ready.
- **Zero host / WASI imports:** Modules run with bounded `max_fuel`, `max_memory_mb`, and `reply_timeout_ms`. Traps or fuel exhaustion abort only that request.
- **Detached background effects (`waitUntil`):** Emit `Cmd::HttpFetch` with `detached: true` to fire-and-forget telemetry or webhooks after replying.
- **No persistence overhead:** If a node dies mid-request, the HTTP connection drops and the client retries. When you need durable state across requests, call a [Durable Object](/docs/primitives/durable-objects/).

## Example Request Worker (`alakir-sdk`)

```rust
use alakir_sdk::{
    Actor, Cmd, Ctx, EffectOutput, HttpResponse, Msg, ObjectKey, SqlParam, export_worker,
};
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
pub struct ReqState {
    req_id: u64,
    rows: Option<Vec<Vec<Option<String>>>>,
}

pub struct EdgeWorker;

impl Actor for EdgeWorker {
    type State = ReqState;

    fn update(mut state: Self::State, msg: Msg, ctx: &mut Ctx) -> (Self::State, Vec<Cmd>) {
        match msg {
            Msg::Http(req) => {
                ctx.info(format!("{} {}", req.method, req.path));
                state.req_id = req.id;
                let cmd = Cmd::query_db_params(
                    1,
                    "app",
                    None,
                    "SELECT title FROM posts WHERE slug = $1",
                    vec![SqlParam::Text(req.path.trim_start_matches('/').into())],
                );
                (state, vec![cmd])
            }
            Msg::EffectResult { id: 1, result } => {
                let resp = match result {
                    EffectOutput::DbRows { rows, .. } => HttpResponse::json(200, &rows),
                    EffectOutput::DbErr(e) => HttpResponse::text(500, e),
                    _ => HttpResponse::text(500, "unexpected effect"),
                };
                (state, vec![Cmd::reply_http(state.req_id, resp)])
            }
            _ => (state, vec![]),
        }
    }
}

export_worker! {
    default: EdgeWorker,
    classes: {}
}
```

Compile for Alakir's Wasm target:

```bash
cargo build --release --target wasm32-unknown-unknown
```

## Static assets (`assets` / `assets_dir`)

Pass an `assets` directory (or Nix package output) to `mkWorker`:

```nix
workers.site = alakir.lib.alakir.mkWorker {
  wasm_path = "${self.packages.${system}.edge-wasm}/lib/edge.wasm";
  assets = self.packages.${system}.static-site;
  routes = [ { host = "example.com"; path_prefix = "/"; } ];
  capabilities = {
    cas = [ "read" ];
  };
};
```

On `alakir deploy`, the CLI walks `assets`, deduplicates every file against S3 CAS (`POST /v1/cas/missing`), uploads a JSON asset manifest (`path -> { digest, content_type }`), and pins only the 32-byte `assets_digest` in Raft. Your Worker reads files via `Cmd::read_asset(id, "/index.html")`, served straight out of each node's local disk CAS cache.

## CLI management

For quick iteration without `flake.nix`, you can also manage Workers directly:

```bash
# Deploy a .wasm module with routes and exported DO classes
alakir worker deploy demo target/wasm32-unknown-unknown/release/demo.wasm \
  --route demo.example.com/ \
  --route demo.example.com/accounts=BankAccount \
  --do BankAccount

# List workers and DO shard status
alakir worker list

# Roll back or delete
alakir worker rollback demo
alakir worker delete demo
```
