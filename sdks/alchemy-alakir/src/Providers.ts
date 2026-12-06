import * as Provider from "alchemy/Provider";
import * as Layer from "effect/Layer";
import { CasLive } from "./Cas.ts";
import { AlakirClientFromEnv, type AlakirClientConfig } from "./Client.ts";
import {
  ConnectDatabaseLive,
  Database,
  DatabaseBranch,
  DatabaseBranchProvider,
  DatabaseProvider,
} from "./Database.ts";
import { DoLive } from "./Do.ts";
import { GetSecretLive, Secret, SecretProvider } from "./Secret.ts";
import { Service, ServiceProvider } from "./Service.ts";
import { Worker, WorkerProvider } from "./Worker.ts";

export class Providers extends Provider.ProviderCollection<Providers>()("Alakir") {}

export const providers = (config?: Partial<AlakirClientConfig>) =>
  Layer.effect(
    Providers,
    Provider.collection([Database, DatabaseBranch, Secret, Worker, Service]),
  ).pipe(
    Layer.provide(
      Layer.mergeAll(
        DatabaseProvider(),
        DatabaseBranchProvider(),
        SecretProvider(),
        WorkerProvider(),
        ServiceProvider(),
      ),
    ),
    Layer.provideMerge(
      Layer.mergeAll(ConnectDatabaseLive, GetSecretLive, CasLive, DoLive),
    ),
    Layer.provideMerge(AlakirClientFromEnv(config)),
    Layer.orDie,
  );
