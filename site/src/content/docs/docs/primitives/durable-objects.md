---
title: Durable Objects
description: Single-writer stateful Elm-Wasm actors with RF=3 durability, Elixir call/cast messaging, alarms, and S3 hibernation.
---

Durable Objects are globally addressable, single-writer stateful actors identified by `(worker, class, id)`. Each instance processes one message at a time, persists state diffs to S3-backed Multi-Raft shards, and hibernates to zero RAM when idle.

## The pure Elm actor model

Every Durable Object implements two pure functions with **zero host or WASI imports**:

```text
update(state, msg, ctx)  ──►  (state', Vec<Cmd>)
view(&state, req, ctx)   ──►  Option<HttpResponse>
```

- **Atomic commits:** When `update` returns `(state', cmds)`, Alakir commits the 4 KiB page diff of `state'` and all durable outbound `cmds` atomically in a single DO Shard Raft entry (`RPO = 0`).
- **Deterministic `ctx`:** Time (`ctx.now_ms()`), randomness (`ctx.uuid_v4()`, `ctx.random_u64()`), resolved secrets/env (`ctx.env(...)`), and structured logs (`ctx.info(...)`) are host-supplied — making actors 100% replayable under Deterministic Simulation Testing.
- **Lock-free `view()`:** Read-only queries run against committed snapshots with zero Raft writes and support historical `--lsn` time-travel.

## Example Durable Object (`alakir-sdk`)

Write a flat domain `Msg` enum with `#[derive(Msg)]` and one pure `update(state, msg, ctx) -> (state, ElmCmd<Msg>)` — zero manual byte decoding, zero `next_id` / `PendingEffect` maps, and automatic `alakir_manifest()` export:

```rust
use alakir_sdk::{
    Ctx, ElmActor, ElmCmd, HttpReply, HttpRequest, HttpResponse, Msg, Reply, ViewCtx, actor,
    do_ref, export_worker,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub enum AccountCall { Balance }

#[derive(Serialize, Deserialize)]
pub enum AccountCast { Credit(i64) }

do_ref!(pub BankAccount, call = AccountCall => i64, cast = AccountCast);

#[derive(Default, Serialize, Deserialize)]
pub struct Account {
    pub balance: i64,
}

#[derive(Msg)]
pub enum AccountMsg {
    #[http("POST /deposit")]
    Deposit(HttpReply),
    #[call]
    Call(AccountCall, Reply<i64>),
    #[cast]
    Cast(AccountCast),
    #[alarm("audit")]
    Audit,
}

pub struct BankAccountActor;

#[actor]
impl ElmActor for BankAccountActor {
    type State = Account;
    type Msg = AccountMsg;

    fn update(mut state: Self::State, msg: Self::Msg, ctx: &mut Ctx) -> (Self::State, ElmCmd<Self::Msg>) {
        match msg {
            AccountMsg::Deposit(reply) => {
                state.balance += 100;
                ctx.info(format!("deposited at {}", ctx.now_ms()));
                let cmd = reply.json(200, &state.balance);
                (state, cmd)
            }
            AccountMsg::Call(AccountCall::Balance, reply) => {
                let bal = state.balance;
                (state, reply.send(&bal))
            }
            AccountMsg::Cast(AccountCast::Credit(delta)) => {
                state.balance += delta;
                (state, ElmCmd::none())
            }
            AccountMsg::Audit => {
                ctx.info("audit alarm fired");
                (state, ElmCmd::none())
            }
        }
    }

    fn view(state: &Self::State, _req: HttpRequest, _ctx: &mut ViewCtx) -> Option<HttpResponse> {
        Some(HttpResponse::json(200, state))
    }
}

export_worker! {
    default: BankAccountActor,
    classes: {
        "BankAccount" => BankAccountActor,
    },
    needs: {
        dos: ["BankAccount"],
    }
}
```

## Inter-actor messaging & alarms

| Command | Semantics |
|---|---|
| `Cmd::call_do(id, target, payload, timeout_ms)` | Synchronous RPC to another DO; replies arrive as `Msg::EffectResult { id, result: EffectOutput::DoReply { payload } }`. |
| `Cmd::cast_do(target, payload)` | Durable, at-most-once fire-and-forget message persisted in the sender's outbox before delivery. |
| `Cmd::reply_call(call_id, payload)` | Replies to an inbound `Msg::Call`. |
| `Cmd::set_alarm(fire_at_ms, tag)` / `Cmd::cancel_alarm(tag)` | Durable timer that survives crashes and wakes a hibernated DO with `Msg::Alarm { tag, fired_at_ms }`. |
| `Cmd::destroy_self()` | Permanently tears down the DO timeline and reclaims storage (used by finite [Workflows](/docs/primitives/workflows/)). |

Payloads larger than `16 KiB` spill automatically to S3 CAS so large messages never bloat DO Shard Raft logs.

## Storage, hibernation, and CLI inspection

Durable Objects live across **8 RF=3 storage shards** backed by Mini-Neon PageServers and batched S3 packfiles (`ALPK\x01`/`ALKR\x01`). After `idle_hibernate_ms` (default `30000` ms), inactive DOs flush to S3 and evict from RAM, waking transparently on the next message or alarm.

```bash
# Lock-free read via view() (with optional --lsn time travel)
alakir do view demo BankAccount acct-1
alakir do view demo BankAccount acct-1 --lsn 12

# Send an HTTP update directly
alakir do call demo BankAccount acct-1 /deposit --method POST

# Clone a DO at current or historical LSN
alakir do fork demo BankAccount acct-1 acct-1-debug --lsn 12

# Force flush to S3 and evict from RAM
alakir do evict demo BankAccount acct-1

# Inspect all 8 DO storage shards
alakir do shards
```
