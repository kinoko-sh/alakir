# Slice 02 — `ui/` Scaffold, Nix Build, Embedding & Shell

## Goal
Stand up the React 19 + TypeScript + Vite + TanStack Router/Query app in `ui/`, package it offline via Nix (`ui/default.nix`), embed `ALAKIR_UI_DIST` into `alakir` via `build.rs` + `src/ui.rs`, and serve it at `/ui/next/*` (leaving `/ui` on `ui.html` until Slice 06).

## Scope
1. **`ui/` workspace & tooling:**
   - `package.json`, `bun.lock`, `tsconfig.json`, `vite.config.ts` (dev proxy `/v1/*` and `/nix-cache/*` to local `alakir` daemon; configurable `base` `/ui/next/` until cutover).
   - `src/api/generated.ts` (generated via `bun run gen:types` locally, injected from `packages.ts-types` in Nix).
   - `src/api/client.ts`: typed `apiFetch<T>()` (Bearer auth from `localStorage`, typed error surface) and reusable `useSse<T>()` (`fetch` ReadableStream with Bearer header + abort + reconnect).
   - `src/styles/tokens.css` & `base.css`: exact paper/ink palette + 4x4 Bayer pixel-dither tokens from `ui.html`.
   - Shared pure primitives: `Panel`, `StatCard`, `Sparkline`, `Badge`, `DataTable`, `Modal`, `Toast`, `CodeBlock`, `EmptyState`.
2. **Routing & Shell:**
   - TanStack Router root layout (Topbar with connection/auth status, Sidebar with grouped Apps + env disclosure + System nav, Error banner, Auth token modal).
   - Full granular route tree skeleton (typed path params + search-param validators) with `/apps` (`?internal=1&q=`) fully implemented and placeholder routes for Slices 03–05.
   - Pure app-grouping helper (`buildApps(state, shards)`) ported cleanly with unit tests (`bun test`).
3. **Nix & Rust embedding:**
   - `ui/default.nix`: pure-Nix `bun.lock` offline cache (matching `site/default.nix`), injects `${tsTypes}/api.ts`, runs `tsc --noEmit && bun test && vite build`.
   - `crates/alakir/build.rs` + `crates/alakir/src/ui.rs`: embeds all files from `ALAKIR_UI_DIST` (with MIME types + immutable cache headers on `/assets/*` + SPA fallback to `index.html`). Compiles cleanly to a tiny stub when `ALAKIR_UI_DIST` is unset.
   - `daemon.rs`: serves `/ui/next` and `/ui/next/*` via `ui::serve_next(path)`; `/ui` remains `ui.html`.
   - `flake.nix`: wire `packages.<sys>.ui` and pass `ALAKIR_UI_DIST=${uiPkg}` to `defaultPkg`; exclude `ui/` from Rust `src` filter so UI edits don't invalidate Rust test/clippy derivations.
4. **Tests:**
   - `bun test` covering `buildApps`, search-param parsers, and `apiFetch`/`useSse` framing.
   - Rust unit/E2E test verifying `/ui/next`, `/ui/next/apps`, `/ui/next/system/ci/foo/bar/runs/123` return `index.html` with security headers, and hashed `/ui/next/assets/*` return `Cache-Control: public, max-age=31536000, immutable`.
