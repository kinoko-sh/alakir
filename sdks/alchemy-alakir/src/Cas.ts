import * as Binding from "alchemy/Binding";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { allocSockBytes, type AllocSockError } from "./AllocSock.ts";
import { isAlakirServiceHost } from "./Types.ts";

export interface ReadOnlyCasClient {
  readonly get: (digest: string) => Effect.Effect<Uint8Array, AllocSockError>;
}

export interface ReadWriteCasClient extends ReadOnlyCasClient {
  readonly put: (
    bytes: Uint8Array,
  ) => Effect.Effect<{ readonly digest: string; readonly len: number }, AllocSockError>;
}

export interface ReadOnlyCas extends Binding.Service<
  ReadOnlyCas,
  "Alakir.ReadOnlyCas",
  () => Effect.Effect<ReadOnlyCasClient>
> {}

export const ReadOnlyCas = Binding.Service<ReadOnlyCas>("Alakir.ReadOnlyCas");

export interface ReadWriteCas extends Binding.Service<
  ReadWriteCas,
  "Alakir.ReadWriteCas",
  () => Effect.Effect<ReadWriteCasClient>
> {}

export const ReadWriteCas = Binding.Service<ReadWriteCas>("Alakir.ReadWriteCas");

const makeReadClient = (): ReadOnlyCasClient => ({
  get: (digest: string) =>
    allocSockBytes("GET", `/v1/cas/${encodeURIComponent(digest)}`).pipe(
      Effect.map((r) => r.body),
    ),
});

export const ReadOnlyCasLive = Layer.succeed(
  ReadOnlyCas,
  Effect.fn(function* () {
    if (!globalThis.__ALCHEMY_RUNTIME__) {
      const host = yield* Binding.Host;
      if (isAlakirServiceHost(host)) {
        yield* host.bind`Alakir.Cas.Read`({ cas: ["read"] });
      }
    }
    return makeReadClient();
  }),
);

export const ReadWriteCasLive = Layer.succeed(
  ReadWriteCas,
  Effect.fn(function* () {
    if (!globalThis.__ALCHEMY_RUNTIME__) {
      const host = yield* Binding.Host;
      if (isAlakirServiceHost(host)) {
        yield* host.bind`Alakir.Cas.ReadWrite`({ cas: ["read", "write"] });
      }
    }
    return {
      ...makeReadClient(),
      put: (bytes: Uint8Array) =>
        allocSockBytes("POST", "/v1/cas", bytes, "application/octet-stream").pipe(
          Effect.map(
            (r) =>
              JSON.parse(new TextDecoder().decode(r.body)) as {
                readonly digest: string;
                readonly len: number;
              },
          ),
        ),
    } satisfies ReadWriteCasClient;
  }),
);

export const CasLive = Layer.mergeAll(ReadOnlyCasLive, ReadWriteCasLive);
