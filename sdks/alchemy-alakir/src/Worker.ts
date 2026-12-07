import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import * as Bundle from "alchemy/Bundle/Bundle";
import { findCwdForBundle, resolveMainPath } from "alchemy/Bundle/TempRoot";
import { deepEqual } from "alchemy/Diff";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import { Stack } from "alchemy/Stack";
import { Stage } from "alchemy/Stage";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import { AlakirClient } from "./Client.ts";
import type { Providers } from "./Providers.ts";
import { sanitizeResourceName, type AlakirCapabilities } from "./Types.ts";

export interface DoClassConfig {
  readonly name: string;
  readonly idleHibernateMs?: number;
  readonly workflow?: boolean;
}

export interface WorkerRouteConfig {
  readonly host: string;
  readonly pathPrefix?: string;
  readonly doClass?: string;
}

export interface WorkerProps {
  /** Logical worker name in Alakir. Defaults to `<stack>-<stage>-<id>`. */
  readonly name?: string;
  /** TypeScript entrypoint exporting Alchemy `ObjectHost` DO classes (`runtime: "js"`). */
  readonly main?: string;
  /** Named export to load from `main` (defaults to `"default"`). */
  readonly handler?: string;
  /** Compiled `wasm32-unknown-unknown` binary path (`runtime: "wasm"`). */
  readonly wasm?: string;
  /** Durable Object classes hosted by this worker. */
  readonly doClasses?: readonly (string | DoClassConfig)[];
  /** Optional HTTP routes targeting this worker or one of its DO classes. */
  readonly routes?: readonly WorkerRouteConfig[];
  readonly env?: Record<string, string>;
  readonly capabilities?: AlakirCapabilities;
}

export interface WorkerAttributes {
  readonly name: string;
  readonly runtime: "wasm" | "js";
  readonly generation: number;
  readonly digest: string;
  readonly app?: string;
  readonly environment?: string;
}

export type Worker = Resource<
  "Alakir.Worker",
  WorkerProps,
  WorkerAttributes,
  never,
  Providers
>;

export const Worker = Resource<Worker>("Alakir.Worker");

export class WorkerBundleError extends Data.TaggedError("Alakir.WorkerBundleError")<{
  readonly message: string;
}> {}

const makeWorkerShim =
  (handler: string) =>
  (importPath: string): string =>
    `
import { runObjectWorker } from "@alchemy.run/alakir/WorkerBootstrap";

globalThis.__ALCHEMY_RUNTIME__ = true;
const { ${handler}: entrypoint } = await import(${JSON.stringify(importPath)});

runObjectWorker(entrypoint);
`;

interface WorkerViewResp {
  readonly name: string;
  readonly runtime?: "wasm" | "js";
  readonly generation: number;
  readonly wasm_digest: string;
  readonly app?: string | null;
  readonly environment?: string | null;
}

export const WorkerProvider = () =>
  Provider.effect(
    Worker,
    Effect.gen(function* () {
      const client = yield* AlakirClient;
      const stack = yield* Stack;
      const stage = yield* Stage;
      const virtualEntryPlugin = yield* Bundle.virtualEntryPlugin;

      const resolveName = (id: string, props?: WorkerProps) =>
        sanitizeResourceName(props?.name ?? `${stack.name}-${stage}-${id}`);
      const appLabel = sanitizeResourceName(stack.name);
      const envLabel = sanitizeResourceName(stage);

      const buildArtifact = Effect.fn(function* (props: WorkerProps) {
        if (props.wasm) {
          const bytes = yield* Effect.try({
            try: () => new Uint8Array(readFileSync(props.wasm!)),
            catch: (e) => new WorkerBundleError({ message: `read wasm ${props.wasm}: ${String(e)}` }),
          });
          return { runtime: "wasm" as const, bytes };
        }
        if (!props.main) {
          return yield* new WorkerBundleError({
            message: "Alakir.Worker requires either `main` (TS ObjectHost) or `wasm` (.wasm path)",
          });
        }
        const realMain = yield* resolveMainPath(props.main);
        const cwd = yield* findCwdForBundle(realMain);
        const handler = props.handler ?? "default";
        const out = yield* Bundle.build(
          {
            input: realMain,
            cwd,
            platform: "node",
            external: (moduleId) => moduleId === "bun" || moduleId.startsWith("bun:"),
            resolve: {
              conditionNames: [...Bundle.BUN_CONDITION_NAMES],
            },
            plugins: [virtualEntryPlugin(makeWorkerShim(handler))],
          },
          {
            format: "esm",
            entryFileNames: "worker.mjs",
            codeSplitting: false,
            sourcemap: false,
            keepNames: true,
          },
        ).pipe(
          Effect.mapError((err) => new WorkerBundleError({ message: String(err) })),
        );
        const entry = out.files[0];
        if (!entry) {
          return yield* new WorkerBundleError({ message: "rolldown produced no worker bundle" });
        }
        const bytes =
          typeof entry.content === "string"
            ? new TextEncoder().encode(entry.content)
            : entry.content;
        return { runtime: "js" as const, bytes };
      });

      const readOne = (name: string) =>
        client
          .requestOptionalJson<WorkerViewResp>("GET", `/v1/workers/${encodeURIComponent(name)}`)
          .pipe(
            Effect.map((v) =>
              v
                ? {
                    name: v.name,
                    runtime: v.runtime ?? "wasm",
                    generation: v.generation,
                    digest: v.wasm_digest,
                    ...(v.app ? { app: v.app } : {}),
                    ...(v.environment ? { environment: v.environment } : {}),
                  }
                : undefined,
            ),
          );

      return {
        stables: ["name"],

        read: Effect.fn(function* ({ id, olds, output }) {
          const name = output?.name ?? resolveName(id, olds);
          return yield* readOne(name);
        }),

        diff: Effect.fn(function* ({ id, olds, news, output }) {
          const oldName = output?.name ?? resolveName(id, olds);
          const newName = resolveName(id, news as WorkerProps);
          if (oldName !== newName) return { action: "replace" as const };
          if (!output) return { action: "update" as const };
          if (!deepEqual(olds, news)) return { action: "update" as const };
          if (output.app !== appLabel || output.environment !== envLabel) {
            return { action: "update" as const };
          }
          const { bytes } = yield* buildArtifact(news as WorkerProps);
          const nextDigest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
          if (output.digest !== nextDigest) return { action: "update" as const };
          return undefined;
        }),

        reconcile: Effect.fn(function* ({ id, news, session }) {
          const name = resolveName(id, news);
          yield* session.note(`Bundling worker ${name}...`);
          const { runtime, bytes } = yield* buildArtifact(news);
          yield* session.note(`Uploading worker ${name} (${bytes.byteLength} bytes, ${runtime})...`);
          const { digest, len } = yield* client.putCas(bytes);

          const doClasses = (news.doClasses ?? []).map((c) =>
            typeof c === "string"
              ? {
                  name: c,
                  idle_hibernate_ms: 60_000,
                  max_fuel: 10_000_000,
                  max_memory_mb: 32,
                  workflow: false,
                }
              : {
                  name: c.name,
                  idle_hibernate_ms: c.idleHibernateMs ?? 60_000,
                  max_fuel: 10_000_000,
                  max_memory_mb: 32,
                  workflow: c.workflow ?? false,
                },
          );

          const routes = (news.routes ?? []).map((r) => ({
            host: r.host,
            path_prefix: r.pathPrefix ?? "/",
            do_class: r.doClass ?? null,
          }));

          yield* client.requestJson("POST", "/v1/workers", {
            name,
            runtime,
            wasm_digest: digest,
            wasm_len: len,
            routes,
            do_classes: doClasses,
            env: news.env ?? {},
            capabilities: news.capabilities ?? null,
            app: appLabel,
            environment: envLabel,
          });

          const view = yield* readOne(name);
          return (
            view ?? {
              name,
              runtime,
              generation: 1,
              digest,
              app: appLabel,
              environment: envLabel,
            }
          );
        }),

        delete: Effect.fn(function* ({ output }) {
          yield* client
            .requestJson("DELETE", `/v1/workers/${encodeURIComponent(output.name)}`)
            .pipe(
              Effect.catchTag("Alakir.ApiError", (err) =>
                err.status === 404 ? Effect.void : Effect.fail(err),
              ),
            );
        }),
      };
    }),
  );
