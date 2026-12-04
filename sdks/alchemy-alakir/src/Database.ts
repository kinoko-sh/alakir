import * as Binding from "alchemy/Binding";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { allocSockJson, type AllocSockError } from "./AllocSock.ts";
import { AlakirClient } from "./Client.ts";
import type { Providers } from "./Providers.ts";
import { isAlakirServiceHost, sanitizeResourceName } from "./Types.ts";

export interface DatabaseProps {
  /** Logical database name in Alakir (lowercase alphanumeric, `-`, `_`). Defaults to logical ID. */
  readonly name?: string;
  /** Optional idle suspend timeout (ms) for Mini-Neon compute. */
  readonly idleSuspendMs?: number;
}

export interface DatabaseAttributes {
  readonly name: string;
  readonly vip: string;
  readonly port: number;
}

export type Database = Resource<
  "Alakir.Database",
  DatabaseProps,
  DatabaseAttributes,
  never,
  Providers
>;

export const Database = Resource<Database>("Alakir.Database");

interface AlakirDatabaseView {
  readonly database: { readonly spec: { readonly name: string } };
  readonly vip: [number, number, number, number] | string;
  readonly port: number;
}

const formatVip = (vip: [number, number, number, number] | string): string =>
  Array.isArray(vip) ? vip.join(".") : String(vip);

export const DatabaseProvider = () =>
  Provider.effect(
    Database,
    Effect.gen(function* () {
      const client = yield* AlakirClient;

      const resolveName = (id: string, props?: DatabaseProps) =>
        sanitizeResourceName(props?.name ?? id);

      const readOne = (name: string) =>
        client
          .requestOptionalJson<AlakirDatabaseView>("GET", `/v1/databases/${encodeURIComponent(name)}`)
          .pipe(
            Effect.map((view) =>
              view
                ? {
                    name: view.database.spec.name,
                    vip: formatVip(view.vip),
                    port: view.port,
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
          const newName = resolveName(id, news as DatabaseProps);
          if (oldName !== newName) {
            return { action: "replace" as const };
          }
          const next = news as DatabaseProps;
          if ((olds?.idleSuspendMs ?? undefined) !== (next?.idleSuspendMs ?? undefined)) {
            return { action: "update" as const };
          }
          return undefined;
        }),

        reconcile: Effect.fn(function* ({ id, news, output }) {
          const name = resolveName(id, news);
          const existing = output ? yield* readOne(name) : yield* readOne(name);
          if (existing) {
            return existing;
          }
          yield* client.requestJson("POST", "/v1/databases", {
            name,
            idle_suspend_ms: news?.idleSuspendMs ?? null,
          });
          const created = yield* readOne(name);
          return (
            created ?? {
              name,
              vip: "127.0.0.1",
              port: 5433,
            }
          );
        }),

        delete: Effect.fn(function* ({ output }) {
          yield* client
            .requestJson("DELETE", `/v1/databases/${encodeURIComponent(output.name)}`)
            .pipe(
              Effect.catchTag("Alakir.ApiError", (err) =>
                err.status === 404 ? Effect.void : Effect.fail(err),
              ),
            );
        }),
      };
    }),
  );

export interface SqlQueryResult {
  readonly columns: readonly string[];
  readonly rows: readonly (readonly unknown[])[];
  readonly rows_affected?: number;
}

export interface DatabaseClient {
  readonly name: string;
  readonly branch: string;
  readonly sql: (query: string) => Effect.Effect<SqlQueryResult, AllocSockError>;
}

export interface ConnectDatabase extends Binding.Service<
  ConnectDatabase,
  "Alakir.ConnectDatabase",
  (database: Database, options?: { readonly branch?: string }) => Effect.Effect<DatabaseClient>
> {}

export const ConnectDatabase = Binding.Service<ConnectDatabase>("Alakir.ConnectDatabase");

export const ConnectDatabaseLive = Layer.succeed(
  ConnectDatabase,
  Effect.fn(function* (database: Database, options?: { readonly branch?: string }) {
    const branch = options?.branch ?? "main";
    const fallbackName = sanitizeResourceName(
      (database as { Props?: DatabaseProps }).Props?.name ?? database.LogicalId,
    );

    if (!globalThis.__ALCHEMY_RUNTIME__) {
      const host = yield* Binding.Host;
      if (isAlakirServiceHost(host)) {
        yield* host.bind`${database}`({
          database: { name: database.name, branch },
        });
      }
    }

    const dbName = fallbackName;
    const querySuffix = branch === "main" ? "" : `?branch=${encodeURIComponent(branch)}`;

    return {
      name: dbName,
      branch,
      sql: (sql: string) =>
        allocSockJson<SqlQueryResult>(
          "POST",
          `/v1/db/${encodeURIComponent(dbName)}/sql${querySuffix}`,
          { sql },
        ),
    } satisfies DatabaseClient;
  }),
);
