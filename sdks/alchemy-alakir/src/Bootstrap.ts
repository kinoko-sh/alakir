import { BunServices } from "@effect/platform-bun";
import { BunHttpServer } from "alchemy/Http";
import { RuntimeConfigProviderLive } from "alchemy/Runtime";
import {
  entrypointLayer,
  resolveProgram,
  runProcess,
  stackFromEnv,
} from "alchemy/Runtime/Bootstrap";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import { CasLive } from "./Cas.ts";
import { ConnectDatabaseLive } from "./Database.ts";
import { DoLive } from "./Do.ts";
import { GetSecretLive } from "./Secret.ts";

export const bootstrap = (entrypoint: unknown): Promise<void> => {
  const hostname = process.env.HOST ?? "127.0.0.1";
  const port = Number(process.env.PORT ?? "3000");

  const platform = Layer.mergeAll(
    BunServices.layer,
    FetchHttpClient.layer,
    SecureRandom.layerWebCrypto,
    Logger.layer([Logger.consolePretty()]),
    ConnectDatabaseLive,
    CasLive,
    GetSecretLive,
    DoLive,
  );

  const services = entrypointLayer(entrypoint).pipe(
    Layer.provideMerge(stackFromEnv),
    Layer.provideMerge(BunHttpServer({ hostname, port })),
    Layer.provideMerge(platform),
    Layer.provideMerge(RuntimeConfigProviderLive),
  );

  const program = resolveProgram("program").pipe(Effect.provide(services), Effect.scoped);
  return runProcess("Alakir service", program);
};
