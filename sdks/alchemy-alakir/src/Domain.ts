import {
  className,
  makePlatform,
  runtimeClaim,
  type Host,
  type Retention,
} from "@alchemy.run/domain/DurableObjects";
import type { Platform } from "@alchemy.run/domain/Platform";
import { ObjectHost } from "alchemy/Workers/ObjectHost";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

export interface DomainObjectsOptions {
  readonly retention?: Retention;
}

/**
 * Host any `@alchemy.run/domain` model (Aggregates, Views, Policies, Projections) natively
 * on Alakir's RF=3 DO Shards (`WorkerRuntime::Js`) via `ObjectHost` — the exact Alakir
 * equivalent of `DomainCloudflare.layerDurableObjects()` and `DomainRivet.layerDurableObjects()`.
 */
export const layerDurableObjects = (
  options: DomainObjectsOptions = {},
): Layer.Layer<Platform | SecureRandom.SecureRandom, never, ObjectHost> =>
  Layer.unwrap(
    Effect.gen(function* () {
      const objects = yield* ObjectHost;
      const host: Host = {
        declare: ({ modelName }, cls, impl) => objects.declare(className(modelName, cls), impl),
        lookup: ({ modelName }, cls) => objects.lookup?.(className(modelName, cls)),
        claimKey: runtimeClaim(objects.name ?? "Alakir"),
      };
      return makePlatform(host, { retention: options.retention ?? {} }).pipe(
        Layer.provideMerge(SecureRandom.layerWebCrypto),
      );
    }),
  ) as Layer.Layer<Platform | SecureRandom.SecureRandom, never, ObjectHost>;
