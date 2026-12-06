import * as Binding from "alchemy/Binding";
import { DefectTag } from "alchemy/Workers/ObjectHost";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { allocSockJson, type AllocSockError } from "./AllocSock.ts";
import { isAlakirServiceHost, sanitizeResourceName } from "./Types.ts";
import type { Worker, WorkerProps } from "./Worker.ts";

export interface DoClient {
  readonly worker: string;
  readonly className: string;
  /** Raw Elixir-style `call` (works with both Rust Elm-Wasm DOs and TS ObjectHost DOs). */
  readonly call: (
    id: string,
    payload: Uint8Array,
    timeoutMs?: number,
  ) => Effect.Effect<{ readonly lsn: number; readonly payload: Uint8Array }, AllocSockError>;
  /** Raw Elixir-style fire-and-forget `cast`. */
  readonly cast: (id: string, payload: Uint8Array) => Effect.Effect<void, AllocSockError>;
  /** Typed JSON RPC method call into a TS `ObjectHost` DO (`{ method, args }`). */
  readonly rpc: <R = unknown>(
    id: string,
    method: string,
    ...args: unknown[]
  ) => Effect.Effect<{ readonly lsn: number; readonly value: R }, AllocSockError>;
  /** Lock-free `GET /v1/do/.../view` snapshot read (0 Raft writes). */
  readonly view: <R = unknown>(
    id: string,
    lsn?: number,
  ) => Effect.Effect<{ readonly lsn: number; readonly value: R | undefined }, AllocSockError>;
}

export interface CallDo extends Binding.Service<
  CallDo,
  "Alakir.CallDo",
  (worker: Worker, className: string) => Effect.Effect<DoClient>
> {}

export const CallDo = Binding.Service<CallDo>("Alakir.CallDo");

export const DoLive = Layer.succeed(
  CallDo,
  Effect.fn(function* (worker: Worker, className: string) {
    const defaultWorkerName =
      process.env.ALCHEMY_STACK_NAME && process.env.ALCHEMY_STAGE
        ? `${process.env.ALCHEMY_STACK_NAME}-${process.env.ALCHEMY_STAGE}-${worker.LogicalId}`
        : worker.LogicalId;
    const workerName = sanitizeResourceName(
      (worker as { Props?: WorkerProps }).Props?.name ?? defaultWorkerName,
    );

    if (!globalThis.__ALCHEMY_RUNTIME__) {
      const host = yield* Binding.Host;
      if (isAlakirServiceHost(host)) {
        yield* host.bind`${worker}.${className}`({
          do: {
            worker: worker.name,
            class: className,
            ops: ["call", "cast"],
          },
        });
      }
    }

    const base = `/v1/do/${encodeURIComponent(workerName)}/${encodeURIComponent(className)}`;

    const call = (id: string, payload: Uint8Array, timeoutMs?: number) =>
      allocSockJson<{ lsn: number; payload_b64: string }>(
        "POST",
        `${base}/${encodeURIComponent(id)}/call`,
        {
          payload_b64: Buffer.from(payload).toString("base64"),
          timeout_ms: timeoutMs,
        },
      ).pipe(
        Effect.map((r) => ({
          lsn: r.lsn,
          payload: new Uint8Array(Buffer.from(r.payload_b64, "base64")),
        })),
      );

    const cast = (id: string, payload: Uint8Array) =>
      allocSockJson("POST", `${base}/${encodeURIComponent(id)}/cast`, {
        payload_b64: Buffer.from(payload).toString("base64"),
      }).pipe(Effect.asVoid);

    const rpc = <R = unknown>(id: string, method: string, ...args: unknown[]) =>
      call(id, new TextEncoder().encode(JSON.stringify({ method, args }))).pipe(
        Effect.flatMap(({ lsn, payload }) => {
          const decoded = JSON.parse(new TextDecoder().decode(payload)) as Record<string, unknown>;
          if (decoded && typeof decoded === "object" && DefectTag in decoded) {
            return Effect.die(new Error(String(decoded[DefectTag])));
          }
          return Effect.succeed({ lsn, value: decoded as unknown as R });
        }),
      );

    const view = <R = unknown>(id: string, lsn?: number) =>
      allocSockJson<{
        lsn: number;
        response?: { status: number; body?: number[] } | null;
      }>(
        "GET",
        `${base}/${encodeURIComponent(id)}/view${lsn !== undefined ? `?lsn=${lsn}` : ""}`,
      ).pipe(
        Effect.map((r) => {
          if (!r.response?.body || r.response.body.length === 0) {
            return { lsn: r.lsn, value: undefined };
          }
          const text = new TextDecoder().decode(new Uint8Array(r.response.body));
          return { lsn: r.lsn, value: JSON.parse(text) as R };
        }),
      );

    return {
      worker: workerName,
      className,
      call,
      cast,
      rpc,
      view,
    } satisfies DoClient;
  }),
);
