---
title: Djinn
description: Alakir-native persistent AI agent sessions built 100% as a standard Alakir mkApp.
---

**[Djinn](https://github.com/kinoko-sh/djinn)** is a first-party Alakir application for running **persistent AI agent sessions** over Slack and HTTP — built 100% as a standard Alakir `mkApp` with zero custom patches in Alakir itself.

It also serves as a real-world reference architecture showing how Elm-Wasm Request Workers, Durable Objects, Mini-Neon Postgres, S3 CAS, ephemeral Nix Jobs, `ALAKIR_SOCK`, and Alakir CI compose together.

## How Djinn uses Alakir

```text
Slack Webhook / Web UI
        │
        ▼
djinn-worker (Elm-Wasm Request Worker + DOs)
  ├── EdgeWorker       POST /slack/events, /api/messages, HTML UI (/, /sessions/<id>)
  ├── Session DO       1 DO per Slack thread (<channel>:<thread_ts>) or web session
  │                      • event dedupe, turn queuing & coalescing while running
  │                      • stores TurnInput in S3 CAS, dispatches Job, watchdog alarms
  ├── Index DO         session registry for the web UI
  └── Catalog DO       workspace / session catalog metadata
        │
        │ Cmd::RunJob ("djinn-runner")
        ▼
djinn-runner (ephemeral Nix Job)
  • connects over ALAKIR_SOCK (CAS + DO cast capabilities)
  • restores SessionArchive from S3 CAS
  • runs pluggable harness (`claude` or `echo` smoke-test mode)
  • uploads updated SessionArchive to S3 CAS
  • casts `JobDone` back to `Session/<id>` → posts reply to Slack thread
```

### Primitives exercised
- **Elm-Wasm Workers & Durable Objects (`djinn-worker`):** Single-writer `Session` DO per thread guarantees ordered message processing, event deduplication, and coalescing when multiple messages arrive mid-turn.
- **S3 CAS (`SessionArchive` & `TurnInput`):** Large conversation archives and turn inputs stay out of Raft and travel between `Session` DOs and ephemeral `djinn-runner` jobs by 32-byte SHA-256 digest.
- **Ephemeral Nix Jobs (`djinn-runner`):** Heavy agent CLI execution (`claude`) runs in an isolated, cgroup-bounded systemd one-shot Job with its own identity-bound `ALAKIR_SOCK`.
- **Mini-Neon Postgres (`databases.djinn`):** Persistent relational state alongside DO session state.
- **Deny-by-default Capabilities & Secrets:** `djinn-worker` declares exact access to `djinn/slack_signing_secret`, `djinn/slack_bot_token`, `djinn/claude_code_oauth_token`, `databases = [ "djinn" ]`, `cas = [ "read" "write" ]`, and its own DO classes.
- **Alakir CI (`deploy-djinn`):** Push-to-deploy on `main` via `flake.nix` `checks` + `alakirCi.effects`.

## Deploying Djinn on your cluster

1. Clone **[github.com/kinoko-sh/djinn](https://github.com/kinoko-sh/djinn)** and configure `.env` with your Slack App credentials and Claude OAuth token (`claude setup-token` → `djinn/claude_code_oauth_token`).
2. Load secrets into your cluster:

```bash
ALAKIR_TOKEN=<cluster-token> alakir secret set --from-env .env --api <cluster-api>
```

3. Deploy the flake app:

```bash
ALAKIR_TOKEN=<cluster-token> alakir deploy .#alakir.x86_64-linux.default --api <cluster-api> --wait
```

4. Point your Slack App Event Subscriptions URL at `https://<your-djinn-host>/slack/events` (subscribe to `app_mention` and/or `message.im`).

:::tip[Zero-token smoke testing]
Set `DJINN_HARNESS=echo` in Djinn's `flake.nix` to test the full EdgeWorker → `Session` DO → S3 CAS → `djinn-runner` Job → Slack reply loop end-to-end without spending LLM tokens.
:::
