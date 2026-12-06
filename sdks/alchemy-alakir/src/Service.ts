import { createHash } from "node:crypto";
import * as Bundle from "alchemy/Bundle/Bundle";
import { findCwdForBundle, resolveMainPath } from "alchemy/Bundle/TempRoot";
import { deepEqual } from "alchemy/Diff";
import { Platform, type Main, type PlatformProps } from "alchemy/Platform";
import * as Provider from "alchemy/Provider";
import type { Resource, ResourceBinding } from "alchemy/Resource";
import { createContainerRuntimeContext, type HostRuntimeContext } from "alchemy/Runtime/Process";
import { envStrings } from "alchemy/RuntimeContext";
import { Stack } from "alchemy/Stack";
import { Stage } from "alchemy/Stage";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import type { ReadOnlyCas, ReadWriteCas } from "./Cas.ts";
import { AlakirClient } from "./Client.ts";
import type { ConnectDatabase } from "./Database.ts";
import type { CallDo } from "./Do.ts";
import type { Providers } from "./Providers.ts";
import type { GetSecret } from "./Secret.ts";
import {
  sanitizeResourceName,
  type AlakirCapabilities,
  type AlakirServiceBinding,
  type CasOp,
  type DoCapability,
} from "./Types.ts";

export interface ServiceRoute {
  readonly host: string;
  readonly pathPrefix?: string;
}

export interface ServiceHealthCheck {
  readonly path: string;
  readonly intervalMs?: number;
  readonly timeoutMs?: number;
  readonly unhealthyThreshold?: number;
}

export interface ServiceResources {
  readonly memoryMb?: number;
  readonly cpuMillicores?: number;
}

export interface ServiceProps extends PlatformProps {
  readonly name?: string;
  readonly main: string;
  readonly handler?: string;
  readonly replicas?: number;
  readonly routes?: readonly ServiceRoute[];
  readonly healthcheck?: ServiceHealthCheck;
  readonly resources?: ServiceResources;
  readonly env?: Record<string, string>;
  readonly storePath?: string;
  readonly runtimeBin?: string;
}

export interface ServiceAttributes {
  readonly name: string;
  readonly generation: number;
  readonly bundleDigest: string;
  readonly capabilities: AlakirCapabilities;
}

export type ServiceShape = Main;

export type Service = Resource<
  "Alakir.Service",
  ServiceProps,
  ServiceAttributes,
  AlakirServiceBinding,
  Providers
>;

export type ServiceServices =
  | ConnectDatabase
  | GetSecret
  | ReadOnlyCas
  | ReadWriteCas
  | CallDo
  | Providers;

export const Service: Platform<Service, ServiceServices, ServiceShape, HostRuntimeContext> = Platform(
  "Alakir.Service",
  {
    createRuntimeContext: createContainerRuntimeContext("Alakir.Service"),
  },
);

export class BundleBuildError extends Data.TaggedError("Alakir.BundleBuildError")<{
  readonly message: string;
}> {}

const makeBootstrapShim =
  (handler: string) =>
  (importPath: string): string =>
    `
import { bootstrap } from "@alchemy.run/alakir/Bootstrap";

globalThis.__ALCHEMY_RUNTIME__ = true;
const { ${handler}: entrypoint } = await import(${JSON.stringify(importPath)});

await bootstrap(entrypoint);
`;

const collectCapabilitiesAndEnv = (bindings: readonly ResourceBinding<AlakirServiceBinding>[]) => {
  const active = bindings.filter(
    (b: ResourceBinding<AlakirServiceBinding> & { action?: string }) => b.action !== "delete",
  );

  const databases = new Set<string>();
  const secrets = new Set<string>();
  const casOps = new Set<CasOp>();
  const dos: DoCapability[] = [];
  const leases = new Set<string>();
  const services = new Set<string>();
  const egress = new Set<string>();
  const mergedEnv: Record<string, unknown> = {};

  for (const b of active) {
    const data = b.data;
    if (!data) continue;
    if (data.env) Object.assign(mergedEnv, data.env);
    if (typeof data.database?.name === "string") databases.add(data.database.name);
    if (typeof data.secret?.name === "string") secrets.add(data.secret.name);
    if (data.cas) {
      for (const op of data.cas) casOps.add(op);
    }
    if (data.do) {
      dos.push({
        worker: typeof data.do.worker === "string" ? data.do.worker : undefined,
        class: data.do.class,
        ops: data.do.ops,
      });
    }
    if (data.lease) leases.add(data.lease);
    if (data.service) services.add(data.service);
    if (data.egress) egress.add(data.egress);
  }

  const capabilities: AlakirCapabilities = {
    secrets: [...secrets].sort(),
    databases: [...databases].sort(),
    dos,
    services: [...services].sort(),
    cas: [...casOps].sort(),
    leases: [...leases].sort(),
    egress: [...egress].sort(),
  };

  return {
    env: envStrings(mergedEnv),
    databases: [...databases].sort(),
    secrets: [...secrets].sort(),
    capabilities,
  };
};

interface ServiceGetResponse {
  readonly name: string;
  readonly generation: number;
  readonly spec: {
    readonly bundle_digest?: string | null;
    readonly capabilities?: AlakirCapabilities | null;
  };
}

export const ServiceProvider = () =>
  Provider.effect(
    Service,
    Effect.gen(function* () {
      const client = yield* AlakirClient;
      const stack = yield* Stack;
      const stage = yield* Stage;
      const virtualEntryPlugin = yield* Bundle.virtualEntryPlugin;

      const resolveName = (id: string, props?: ServiceProps) =>
        sanitizeResourceName(props?.name ?? `${stack.name}-${stage}-${id}`);

      const bundleEntry = Effect.fn(function* (props: ServiceProps) {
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
            plugins: [virtualEntryPlugin(makeBootstrapShim(handler))],
          },
          {
            format: "esm",
            entryFileNames: "index.mjs",
            codeSplitting: false,
            sourcemap: false,
            keepNames: true,
          },
        ).pipe(
          Effect.mapError((err) => new BundleBuildError({ message: String(err) })),
        );

        const entry = out.files[0];
        if (!entry) {
          return yield* new BundleBuildError({ message: "rolldown produced no output file" });
        }
        const bytes =
          typeof entry.content === "string"
            ? new TextEncoder().encode(entry.content)
            : entry.content;
        return { bytes, hash: out.hash };
      });

      const readOne = (name: string) =>
        client
          .requestOptionalJson<ServiceGetResponse>("GET", `/v1/services/${encodeURIComponent(name)}`)
          .pipe(
            Effect.map((view) =>
              view
                ? {
                    name: view.name,
                    generation: view.generation,
                    bundleDigest: view.spec.bundle_digest ?? "",
                    capabilities: view.spec.capabilities ?? {},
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

        diff: Effect.fn(function* ({ id, olds, news, oldBindings, newBindings, output }) {
          const oldName = output?.name ?? resolveName(id, olds);
          const newName = resolveName(id, news as ServiceProps);
          if (oldName !== newName) return { action: "replace" as const };
          if (!output) return { action: "update" as const };
          if (!deepEqual(olds, news) || !deepEqual(oldBindings, newBindings)) {
            return { action: "update" as const };
          }
          const { bytes } = yield* bundleEntry(news as ServiceProps);
          const nextDigest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
          if (output.bundleDigest !== nextDigest) {
            return { action: "update" as const };
          }
          return undefined;
        }),

        reconcile: Effect.fn(function* ({ id, news, bindings, session }) {
          const name = resolveName(id, news);
          yield* session.note(`Bundling ${name}...`);
          const { bytes } = yield* bundleEntry(news);
          yield* session.note(`Uploading CAS bundle (${bytes.byteLength} bytes)...`);
          const { digest } = yield* client.putCas(bytes);

          const bound = collectCapabilitiesAndEnv(bindings);
          const runtimeBin = news.runtimeBin ?? "bun";
          const spec = {
            name,
            store_path: news.storePath ?? "",
            exec: [runtimeBin, "run", "$ALAKIR_BUNDLE"],
            bundle_digest: digest,
            replicas: news.replicas ?? 1,
            routes: (news.routes ?? []).map((r) => ({
              host: r.host.replaceAll("{stage}", sanitizeResourceName(stage)),
              path_prefix: r.pathPrefix ?? "/",
            })),
            healthcheck: news.healthcheck
              ? { HttpGet: { path: news.healthcheck.path } }
              : null,
            resources: {
              memory_mb: news.resources?.memoryMb ?? 256,
              cpu_millicores: news.resources?.cpuMillicores ?? 500,
            },
            env: {
              ALCHEMY_STACK_NAME: stack.name,
              ALCHEMY_STAGE: stage,
              ALCHEMY_PHASE: "runtime",
              ...bound.env,
              ...(news.env ?? {}),
            },
            secrets: bound.secrets,
            secret_env: {},
            databases: bound.databases,
            placement: {},
            strategy: "Rolling",
            internal_port: null,
            pre_deploy: null,
            capabilities: bound.capabilities,
          };

          yield* session.note(`Deploying service ${name} (${digest.slice(0, 19)}...)...`);
          yield* client.requestJson("POST", "/v1/deploy", spec);
          const view = yield* readOne(name);
          return (
            view ?? {
              name,
              generation: 1,
              bundleDigest: digest,
              capabilities: bound.capabilities,
            }
          );
        }),

        delete: Effect.fn(function* ({ output }) {
          yield* client
            .requestJson("DELETE", `/v1/services/${encodeURIComponent(output.name)}`)
            .pipe(
              Effect.catchTag("Alakir.ApiError", (err) =>
                err.status === 404 ? Effect.void : Effect.fail(err),
              ),
            );
        }),
      };
    }),
  );
