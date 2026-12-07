import { createHash } from "node:crypto";
import * as Binding from "alchemy/Binding";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import { Stack } from "alchemy/Stack";
import { Stage } from "alchemy/Stage";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import { allocSockJson, type AllocSockError } from "./AllocSock.ts";
import { AlakirClient } from "./Client.ts";
import type { Providers } from "./Providers.ts";
import { isAlakirServiceHost, sanitizeResourceName } from "./Types.ts";

export interface SecretProps {
  readonly name?: string;
  readonly value: Redacted.Redacted<string> | string;
}

export interface SecretAttributes {
  readonly name: string;
  readonly sha256: string;
}

export type Secret = Resource<
  "Alakir.Secret",
  SecretProps,
  SecretAttributes,
  never,
  Providers
>;

export const Secret = Resource<Secret>("Alakir.Secret");

const unwrapSecret = (value: Redacted.Redacted<string> | string): string =>
  Redacted.isRedacted(value) ? Redacted.value(value) : value;

const hashSecret = (plain: string): string =>
  createHash("sha256").update(plain, "utf8").digest("hex");

export const SecretProvider = () =>
  Provider.effect(
    Secret,
    Effect.gen(function* () {
      const client = yield* AlakirClient;
      const stack = yield* Stack;
      const stage = yield* Stage;

      const resolveName = (id: string, props?: SecretProps) =>
        sanitizeResourceName(props?.name ?? `${stack.name}-${stage}-${id}`);

      return {
        stables: ["name"],

        read: Effect.fn(function* ({ id, olds, output }) {
          const name = output?.name ?? resolveName(id, olds);
          const meta = yield* client.requestOptionalJson<{
            readonly name: string;
            readonly sha256?: string | null;
          }>("GET", `/v1/secrets/${encodeURIComponent(name)}`);
          if (!meta) return undefined;
          return { name: meta.name, sha256: meta.sha256 ?? output?.sha256 ?? "" };
        }),

        diff: Effect.fn(function* ({ id, olds, news, output }) {
          const oldName = output?.name ?? resolveName(id, olds);
          const newName = resolveName(id, news as SecretProps);
          if (oldName !== newName) return { action: "replace" as const };
          const newHash = hashSecret(unwrapSecret((news as SecretProps).value));
          if (output?.sha256 !== newHash) return { action: "update" as const };
          return undefined;
        }),

        reconcile: Effect.fn(function* ({ id, news }) {
          const name = resolveName(id, news);
          const plain = unwrapSecret(news.value);
          const bytes = Array.from(new TextEncoder().encode(plain));
          yield* client.requestJson("PUT", `/v1/secrets/${encodeURIComponent(name)}`, {
            value: bytes,
          });
          return { name, sha256: hashSecret(plain) };
        }),

        delete: Effect.fn(function* ({ output }) {
          yield* client
            .requestJson("DELETE", `/v1/secrets/${encodeURIComponent(output.name)}`)
            .pipe(
              Effect.catchTag("Alakir.ApiError", (err) =>
                err.status === 404 ? Effect.void : Effect.fail(err),
              ),
            );
        }),
      };
    }),
  );

export interface SecretHandle {
  readonly name: string;
  /** Secret plaintext, cached in-process for 60s to avoid hammering `ALAKIR_SOCK` on hot paths (e.g. healthchecks). */
  readonly value: Effect.Effect<string, AllocSockError>;
  /** Always fetch fresh secret plaintext from `ALAKIR_SOCK`, refreshing the cache. */
  readonly freshValue: Effect.Effect<string, AllocSockError>;
}

export interface GetSecret extends Binding.Service<
  GetSecret,
  "Alakir.GetSecret",
  (secret: Secret) => Effect.Effect<SecretHandle>
> {}

export const GetSecret = Binding.Service<GetSecret>("Alakir.GetSecret");

export const GetSecretLive = Layer.succeed(
  GetSecret,
  Effect.fn(function* (secret: Secret) {
    const defaultSecretName =
      process.env.ALCHEMY_STACK_NAME && process.env.ALCHEMY_STAGE
        ? `${process.env.ALCHEMY_STACK_NAME}-${process.env.ALCHEMY_STAGE}-${secret.LogicalId}`
        : secret.LogicalId;
    const name = sanitizeResourceName(
      (secret as { Props?: SecretProps }).Props?.name ?? defaultSecretName,
    );

    if (!globalThis.__ALCHEMY_RUNTIME__) {
      const host = yield* Binding.Host;
      if (isAlakirServiceHost(host)) {
        yield* host.bind`${secret}`({
          secret: { name: secret.name },
        });
      }
    }

    let cached: { readonly value: string; readonly expiresAt: number } | undefined;
    const fetchFresh = allocSockJson<{ value_utf8?: string; value_b64: string }>(
      "GET",
      `/v1/secrets/${encodeURIComponent(name)}`,
    ).pipe(
      Effect.map((res) => {
        const value =
          res.value_utf8 !== undefined
            ? res.value_utf8
            : Buffer.from(res.value_b64, "base64").toString("utf8");
        cached = { value, expiresAt: Date.now() + 60_000 };
        return value;
      }),
    );

    return {
      name,
      value: Effect.suspend(() =>
        cached && Date.now() < cached.expiresAt ? Effect.succeed(cached.value) : fetchFresh,
      ),
      freshValue: fetchFresh,
    } satisfies SecretHandle;
  }),
);
