import * as Context from "effect/Context";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

export class AlakirApiError extends Data.TaggedError("Alakir.ApiError")<{
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly message: string;
}> {}

export interface AlakirClientConfig {
  readonly apiUrl: string;
  readonly token?: string;
}

export interface AlakirClientShape {
  readonly apiUrl: string;
  readonly requestJson: <T = unknown>(
    method: string,
    path: string,
    body?: unknown,
  ) => Effect.Effect<T, AlakirApiError>;
  readonly requestOptionalJson: <T = unknown>(
    method: string,
    path: string,
  ) => Effect.Effect<T | undefined, AlakirApiError>;
  readonly head: (path: string) => Effect.Effect<{ exists: boolean; headers: Headers }, AlakirApiError>;
  readonly putCas: (bytes: Uint8Array) => Effect.Effect<{ digest: string; len: number }, AlakirApiError>;
}

export class AlakirClient extends Context.Service<AlakirClient, AlakirClientShape>()(
  "Alakir.Client",
) {}

const normalizeBaseUrl = (raw: string): string => {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return trimmed;
  }
  return `http://${trimmed}`;
};

export const makeAlakirClient = (config: AlakirClientConfig): AlakirClientShape => {
  const base = normalizeBaseUrl(config.apiUrl);
  const authHeaders = (): Record<string, string> =>
    config.token ? { Authorization: `Bearer ${config.token}` } : {};

  const doFetch = (method: string, path: string, body?: BodyInit, contentType?: string) =>
    Effect.tryPromise({
      try: async () => {
        const headers: Record<string, string> = { ...authHeaders() };
        if (contentType) headers["Content-Type"] = contentType;
        return await fetch(`${base}${path}`, { method, headers, body });
      },
      catch: (cause) =>
        new AlakirApiError({
          method,
          path,
          status: 0,
          message: `request failed (${base}${path}): ${String(cause)}`,
        }),
    });

  const requestJson = <T = unknown>(
    method: string,
    path: string,
    body?: unknown,
  ): Effect.Effect<T, AlakirApiError> =>
    Effect.gen(function* () {
      const payload = body === undefined ? undefined : JSON.stringify(body);
      const resp = yield* doFetch(
        method,
        path,
        payload,
        payload === undefined ? undefined : "application/json",
      );
      const text = yield* Effect.tryPromise({
        try: () => resp.text(),
        catch: (e) =>
          new AlakirApiError({ method, path, status: resp.status, message: String(e) }),
      });
      if (!resp.ok) {
        return yield* new AlakirApiError({
          method,
          path,
          status: resp.status,
          message: text || resp.statusText,
        });
      }
      if (!text.trim()) return undefined as T;
      return JSON.parse(text) as T;
    });

  const requestOptionalJson = <T = unknown>(
    method: string,
    path: string,
  ): Effect.Effect<T | undefined, AlakirApiError> =>
    requestJson<T>(method, path).pipe(
      Effect.catchTag("Alakir.ApiError", (err) =>
        err.status === 404 ? Effect.succeed(undefined) : Effect.fail(err),
      ),
    );

  const head = (path: string) =>
    Effect.gen(function* () {
      const resp = yield* doFetch("HEAD", path);
      if (resp.status === 404) {
        return { exists: false, headers: resp.headers };
      }
      if (!resp.ok) {
        return yield* new AlakirApiError({
          method: "HEAD",
          path,
          status: resp.status,
          message: resp.statusText,
        });
      }
      return { exists: true, headers: resp.headers };
    });

  const putCas = (bytes: Uint8Array) =>
    Effect.gen(function* () {
      const resp = yield* doFetch(
        "POST",
        "/v1/cas",
        bytes as unknown as BodyInit,
        "application/octet-stream",
      );
      const text = yield* Effect.tryPromise({
        try: () => resp.text(),
        catch: (e) =>
          new AlakirApiError({ method: "POST", path: "/v1/cas", status: resp.status, message: String(e) }),
      });
      if (!resp.ok) {
        return yield* new AlakirApiError({
          method: "POST",
          path: "/v1/cas",
          status: resp.status,
          message: text || resp.statusText,
        });
      }
      return JSON.parse(text) as { digest: string; len: number };
    });

  return {
    apiUrl: base,
    requestJson,
    requestOptionalJson,
    head,
    putCas,
  };
};

export const AlakirClientFromEnv = (override?: Partial<AlakirClientConfig>) =>
  Layer.sync(AlakirClient, () =>
    makeAlakirClient({
      apiUrl: override?.apiUrl ?? process.env.ALAKIR_API ?? "http://127.0.0.1:7400",
      token: override?.token ?? process.env.ALAKIR_TOKEN,
    }),
  );
