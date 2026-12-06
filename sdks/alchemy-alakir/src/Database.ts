import * as Binding from "alchemy/Binding";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import { Stage } from "alchemy/Stage";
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

export interface DatabaseBranchProps {
  /** Logical database name in Alakir to fork from (e.g. `"notes"`). */
  readonly database: string;
  /** Branch name (defaults to sanitized Alchemy `Stage`). */
  readonly name?: string;
  /** Parent branch to fork from (defaults to `"main"`). */
  readonly parent?: string;
  /** Optional explicit parent LSN to fork at (defaults to latest committed LSN). */
  readonly forkLsn?: number;
}

export interface DatabaseBranchAttributes {
  readonly database: string;
  readonly name: string;
  readonly parent: string;
  readonly forkLsn: number;
}

export type DatabaseBranch = Resource<
  "Alakir.DatabaseBranch",
  DatabaseBranchProps,
  DatabaseBranchAttributes,
  never,
  Providers
>;

export const DatabaseBranch = Resource<DatabaseBranch>("Alakir.DatabaseBranch");

interface AlakirBranchView {
  readonly meta: {
    readonly name: string;
    readonly parent?: string | null;
    readonly fork_lsn?: number | null;
  };
}

export const DatabaseBranchProvider = () =>
  Provider.effect(
    DatabaseBranch,
    Effect.gen(function* () {
      const client = yield* AlakirClient;
      const stage = yield* Stage;

      const resolveDb = (props?: DatabaseBranchProps) =>
        sanitizeResourceName(props?.database ?? "default");
      const resolveBranch = (id: string, props?: DatabaseBranchProps) =>
        sanitizeResourceName(props?.name ?? stage ?? id);
      const resolveParent = (props?: DatabaseBranchProps) =>
        sanitizeResourceName(props?.parent ?? "main");

      const readOne = (database: string, name: string) =>
        client
          .requestOptionalJson<AlakirBranchView[]>(
            "GET",
            `/v1/databases/${encodeURIComponent(database)}/branches`,
          )
          .pipe(
            Effect.map((list) => {
              const found = list?.find((b) => b.meta.name === name);
              return found
                ? {
                    database,
                    name: found.meta.name,
                    parent: found.meta.parent ?? "main",
                    forkLsn: found.meta.fork_lsn ?? 0,
                  }
                : undefined;
            }),
          );

      return {
        stables: ["database", "name"],

        read: Effect.fn(function* ({ id, olds, output }) {
          const database = output?.database ?? resolveDb(olds);
          const name = output?.name ?? resolveBranch(id, olds);
          return yield* readOne(database, name);
        }),

        diff: Effect.fn(function* ({ id, olds, news, output }) {
          const oldDb = output?.database ?? resolveDb(olds);
          const newDb = resolveDb(news as DatabaseBranchProps);
          const oldName = output?.name ?? resolveBranch(id, olds);
          const newName = resolveBranch(id, news as DatabaseBranchProps);
          const oldParent = output?.parent ?? resolveParent(olds);
          const newParent = resolveParent(news as DatabaseBranchProps);
          if (oldDb !== newDb || oldName !== newName || oldParent !== newParent) {
            return { action: "replace" as const };
          }
          return undefined;
        }),

        reconcile: Effect.fn(function* ({ id, news }) {
          const database = resolveDb(news);
          const name = resolveBranch(id, news);
          const parent = resolveParent(news);
          const existing = yield* readOne(database, name);
          if (existing) {
            return existing;
          }
          yield* client.requestJson(
            "POST",
            `/v1/databases/${encodeURIComponent(database)}/branches`,
            {
              name,
              parent,
              fork_lsn: news.forkLsn ?? null,
            },
          );
          const created = yield* readOne(database, name);
          return (
            created ?? {
              database,
              name,
              parent,
              forkLsn: news.forkLsn ?? 0,
            }
          );
        }),

        delete: Effect.fn(function* ({ output }) {
          if (output.name === "main") return;
          yield* client
            .requestJson(
              "DELETE",
              `/v1/databases/${encodeURIComponent(output.database)}/branches/${encodeURIComponent(output.name)}`,
            )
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

export type DatabaseTarget = Database | DatabaseBranch;

export interface ConnectDatabase extends Binding.Service<
  ConnectDatabase,
  "Alakir.ConnectDatabase",
  (target: DatabaseTarget, options?: { readonly branch?: string }) => Effect.Effect<DatabaseClient>
> {}

export const ConnectDatabase = Binding.Service<ConnectDatabase>("Alakir.ConnectDatabase");

export const ConnectDatabaseLive = Layer.succeed(
  ConnectDatabase,
  Effect.fn(function* (target: DatabaseTarget, options?: { readonly branch?: string }) {
    const isBranch = target.Type === "Alakir.DatabaseBranch";
    const fallbackDbName = isBranch
      ? sanitizeResourceName((target as { Props?: DatabaseBranchProps }).Props?.database ?? "default")
      : sanitizeResourceName(
          (target as { Props?: DatabaseProps }).Props?.name ?? target.LogicalId,
        );
    const branch = options?.branch
      ?? (isBranch
        ? sanitizeResourceName(
            (target as { Props?: DatabaseBranchProps }).Props?.name ??
              process.env.ALCHEMY_STAGE ??
              target.LogicalId,
          )
        : "main");

    if (!globalThis.__ALCHEMY_RUNTIME__) {
      const host = yield* Binding.Host;
      if (isAlakirServiceHost(host)) {
        const dbOutput = isBranch
          ? (target as DatabaseBranch).database
          : (target as Database).name;
        yield* host.bind`${target}`({
          database: { name: dbOutput, branch },
        });
      }
    }

    const dbName = fallbackDbName;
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
