import * as http from "node:http";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";

export class AllocSockError extends Data.TaggedError("Alakir.AllocSockError")<{
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly message: string;
}> {}

export interface AllocSockResponse {
  readonly status: number;
  readonly body: Uint8Array;
}

const getSocketPath = (): string => {
  const sock = process.env.ALAKIR_SOCK;
  if (!sock) {
    throw new Error("ALAKIR_SOCK environment variable is not set");
  }
  return sock;
};

const rawUnixRequest = (
  socketPath: string,
  method: string,
  path: string,
  body?: Uint8Array,
  contentType?: string,
): Promise<AllocSockResponse> =>
  new Promise((resolve, reject) => {
    const headers: Record<string, string | number> = {
      Host: "alakir.sock",
    };
    if (contentType) headers["Content-Type"] = contentType;
    if (body) headers["Content-Length"] = body.byteLength;

    const req = http.request(
      {
        socketPath,
        method,
        path,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode ?? 500,
            body: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength),
          });
        });
      },
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });

export const allocSockBytes = (
  method: string,
  path: string,
  body?: Uint8Array,
  contentType?: string,
): Effect.Effect<AllocSockResponse, AllocSockError> =>
  Effect.tryPromise({
    try: () => rawUnixRequest(getSocketPath(), method, path, body, contentType),
    catch: (cause) =>
      new AllocSockError({
        method,
        path,
        status: 0,
        message: String(cause),
      }),
  }).pipe(
    Effect.flatMap((resp) =>
      resp.status >= 200 && resp.status < 300
        ? Effect.succeed(resp)
        : Effect.fail(
            new AllocSockError({
              method,
              path,
              status: resp.status,
              message: new TextDecoder().decode(resp.body),
            }),
          ),
    ),
  );

export const allocSockJson = <T = unknown>(
  method: string,
  path: string,
  body?: unknown,
): Effect.Effect<T, AllocSockError> => {
  const bytes =
    body === undefined ? undefined : new TextEncoder().encode(JSON.stringify(body));
  return allocSockBytes(
    method,
    path,
    bytes,
    bytes === undefined ? undefined : "application/json",
  ).pipe(
    Effect.map((resp) => {
      const text = new TextDecoder().decode(resp.body);
      return (text.trim() ? JSON.parse(text) : undefined) as T;
    }),
  );
};
