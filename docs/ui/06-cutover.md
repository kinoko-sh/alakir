# Slice 06 — Cutover, CSP Hardening & Cleanup

## Goal
Switch production `/` and `/ui/*` to the new SPA, remove the legacy `ui.html`, tighten CSP headers, and replace the legacy `ui-syntax` Nix check with the full TypeScript + Vite build check.

## Scope
1. **Cutover (`ui/` + `crates/alakir`):**
   - Set Vite `base: '/ui/'` and TanStack Router `basepath: '/ui'`.
   - In `crates/alakir/src/daemon.rs`: redirect `GET /` → `/ui` (or serve `index.html`) and route `GET/HEAD /ui` and `/ui/*` to `ui::serve(path)` (removing `/ui/next` alias).
   - Delete `crates/alakir/src/ui.html`.
2. **Security & CSP hardening (`crates/alakir/src/http.rs`):**
   - Tighten `Content-Security-Policy` to remove `'unsafe-inline'` from `script-src` (`script-src 'self'`).
   - Verify all existing security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) are preserved on every `/ui/*` response.
3. **Nix & CI (`flake.nix`):**
   - Remove `.html` filter workaround for `ui.html` if no longer needed.
   - Replace `checks.<sys>.ui-syntax` with `checks.<sys>.ui` (which depends on `packages.<sys>.ts-types` and runs `tsc --noEmit`, `bun test`, and `vite build`) and update `alakirCi.effects` (`deploy-upcloud` `needs`).
4. **Verification:**
   - Full `nix flake check` (all Rust + UI + `ts-types` checks) and `daemon_e2e` / `ingress_test` verifying `/ui`, deep-link hard reloads, hashed asset caching, and strict CSP.
