# Slice 04 — `_telemetry` Ingest, Auto-Tracing & OTLP/HTTP

## Goal
Build self-contained observability on top of the built-in `_telemetry` (`Local`) stream with zero-instrumentation distributed tracing across every Alakir boundary.

## Scope
1. **`crates/alakir/src/telemetry.rs`:**
   - Built-in `_telemetry` (`Local`) stream with `TelemetryRecord::Span | Log`, keyed by `trace_id`, tagged with `type`, `service`, `level`, `kind`.
   - `tracing` + `tracing-subscriber` custom `AlakirTelemetryLayer` (daemon stderr + `_telemetry`; `alakir-core` stays zero-dep).
   - W3C `traceparent` parser/generator + span context helpers.
   - Localhost OTLP/HTTP protobuf ingest (`prost`, ~250 LoC) for `/v1/traces` and `/v1/logs`; supervisor auto-injects `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS=x-alakir-alloc=<hmac>`, `OTEL_SERVICE_NAME`.
2. **Automatic Boundary Propagation:**
   - `ingress/proxy.rs`: parse/mint `traceparent`, emit root HTTP span, echo `x-alakir-trace-id`.
   - `do_runtime.rs`: auto-spans for Wasm turns & `Cmd`s (`lsn`, `fuel`, `dirty_pages`), stamp `StepOutput.logs`, propagate `traceparent` on `HttpFetch`/`CallDo` and Span Links on async `CastDo`/`SetAlarm`.
   - `neon_compute.rs`: SQL spans (`db`, `branch`, `lsn`, `rows`, `pages_read`, `s3_fetches`).
   - `alloc_sock.rs`: propagate `traceparent` from Nix service calls.
   - `runtime/systemd.rs` & `mock.rs`: continuous `journald`/stdout tailer feeding `_telemetry` (auto-parsing JSON logs).
3. **Tests:** E2E trace propagation across Ingress → Worker → DO → Mini-Neon → Nix service + OTLP protobuf ingest test.
