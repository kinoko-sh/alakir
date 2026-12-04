import {
  Callbacks,
  CallbackError,
  resolveCallbackSchedule,
  type Callback,
  type CallbackRecurrence,
  type CallbackScheduleOptions,
  type CallbackStatus,
} from "alchemy/Callback";
import { RuntimeContext } from "alchemy/RuntimeContext";
import {
  DefectTag,
  ObjectHost,
  ObjectState,
  objectName,
  parseObjectName,
  type ListOptions,
  type Namespace,
  type ObjectImpl,
  type ObjectStateShape,
  type ObjectStorage,
  type Stub,
} from "alchemy/Workers/ObjectHost";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Scope from "effect/Scope";
import { CallDo, type DoClient } from "./Do.ts";
import type { Worker } from "./Worker.ts";

export const OBJECT_HOST_CLASS = "Object";

export interface HostCallTarget {
  readonly worker: string;
  readonly class: string;
  readonly id: string;
}

export type HostCallFn = (
  target: HostCallTarget,
  payload: Uint8Array,
  timeoutMs?: number,
) => Promise<Uint8Array>;

export interface StepContextWire {
  readonly now_ms: number;
  readonly rng_seed: number[];
  readonly env: Record<string, string>;
  readonly self_key?: { readonly worker: string; readonly class: string; readonly id: string } | null;
}

export interface HttpRequestWire {
  readonly id: number;
  readonly method: string;
  readonly path: string;
  readonly query?: Record<string, string>;
  readonly headers?: Record<string, string>;
  readonly body?: number[];
}

export interface HttpResponseWire {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: number[];
}

export type MsgWire =
  | { readonly Http: HttpRequestWire }
  | { readonly Call: { readonly from?: unknown; readonly call_id: number; readonly payload: number[] } }
  | { readonly Cast: { readonly from?: unknown; readonly payload: number[] } }
  | { readonly Alarm: { readonly tag: string; readonly fired_at_ms: number } }
  | { readonly EffectResult: { readonly id: number; readonly result: unknown } };

export interface StepInputWire {
  readonly class: string;
  readonly state: number[];
  readonly msg: MsgWire;
  readonly ctx: StepContextWire;
}

export interface ViewInputWire {
  readonly class: string;
  readonly state: number[];
  readonly req: HttpRequestWire;
  readonly ctx: {
    readonly now_ms: number;
    readonly env: Record<string, string>;
    readonly self_key?: { readonly worker: string; readonly class: string; readonly id: string } | null;
  };
}

export interface LogEntryWire {
  readonly level: "debug" | "info" | "warn" | "error";
  readonly message: string;
}

export interface StepOutputWire {
  readonly state: number[];
  readonly cmds: unknown[];
  readonly logs: LogEntryWire[];
}

export interface ViewOutputWire {
  readonly response: HttpResponseWire | null;
  readonly logs: LogEntryWire[];
}

interface PersistedCallbackJob {
  readonly callback: string;
  readonly id: string;
  readonly scheduledAt: number;
  readonly progress?: number;
  readonly recurrence?: CallbackRecurrence;
  readonly payload: unknown;
}

interface ActiveStepCallContextShape {
  readonly workerName: string;
  readonly doClass: string;
  readonly hostCall: HostCallFn;
}

const ActiveStepCallContext = Context.Reference<ActiveStepCallContextShape | undefined>(
  "Alakir/ActiveStepCallContext",
  { defaultValue: () => undefined },
);

const CALLBACK_KEY_PREFIX = "__alakir_cb__:";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const decodeKvState = (bytes: number[]): Map<string, unknown> => {
  if (!bytes || bytes.length === 0) return new Map();
  const raw = decoder.decode(new Uint8Array(bytes));
  if (!raw.trim()) return new Map();
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  return new Map(Object.entries(parsed));
};

const encodeKvState = (kv: Map<string, unknown>): number[] => {
  const obj: Record<string, unknown> = {};
  for (const key of [...kv.keys()].sort()) {
    obj[key] = kv.get(key);
  }
  return Array.from(encoder.encode(JSON.stringify(obj)));
};

const makeInMemoryStorage = (kv: Map<string, unknown>): ObjectStorage => ({
  get: <T>(key: string) => Effect.sync(() => kv.get(key) as T | undefined),
  put: ((keyOrEntries: string | Record<string, unknown>, value?: unknown) =>
    Effect.sync(() => {
      if (typeof keyOrEntries === "string") {
        kv.set(keyOrEntries, value);
      } else {
        for (const [k, v] of Object.entries(keyOrEntries)) {
          kv.set(k, v);
        }
      }
    })) as ObjectStorage["put"],
  delete: ((keyOrKeys: string | ReadonlyArray<string>) =>
    Effect.sync(() => {
      if (typeof keyOrKeys === "string") {
        return kv.delete(keyOrKeys);
      }
      let count = 0;
      for (const k of keyOrKeys) {
        if (kv.delete(k)) count += 1;
      }
      return count;
    })) as ObjectStorage["delete"],
  list: <T>(options?: ListOptions) =>
    Effect.sync(() => {
      let keys = [...kv.keys()].sort();
      if (options?.prefix !== undefined) {
        keys = keys.filter((k) => k.startsWith(options.prefix!));
      }
      if (options?.start !== undefined) {
        keys = keys.filter((k) => k >= options.start!);
      }
      if (options?.startAfter !== undefined) {
        keys = keys.filter((k) => k > options.startAfter!);
      }
      if (options?.end !== undefined) {
        keys = keys.filter((k) => k < options.end!);
      }
      if (options?.reverse) {
        keys.reverse();
      }
      if (options?.limit !== undefined) {
        keys = keys.slice(0, options.limit);
      }
      const out = new Map<string, T>();
      for (const k of keys) {
        out.set(k, kv.get(k) as T);
      }
      return out;
    }),
  transaction: <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.suspend(() => {
      const snapshot = new Map(kv);
      return effect.pipe(
        Effect.tapCause(() =>
          Effect.sync(() => {
            kv.clear();
            for (const [k, v] of snapshot) kv.set(k, v);
          }),
        ),
      );
    }),
});

/**
 * Effect Clock anchored to Alakir's `ctx.now_ms` (Kinoko DST-compatible) that advances
 * monotonically across `Effect.sleep(...)` so time-bounded loops (e.g. `@alchemy.run/domain`
 * backfill polls and transit retries) advance and terminate cleanly.
 */
const deterministicClockLayer = (baseNowMs: number) => {
  const stepStartHr = process.hrtime.bigint();
  const currentMs = () =>
    baseNowMs + Number((process.hrtime.bigint() - stepStartHr) / 1_000_000n);
  const currentNanos = () =>
    BigInt(baseNowMs) * 1_000_000n + (process.hrtime.bigint() - stepStartHr);
  return Layer.succeed(Clock.Clock, {
    currentTimeMillisUnsafe: currentMs,
    currentTimeMillis: Effect.sync(currentMs),
    currentTimeNanosUnsafe: currentNanos,
    currentTimeNanos: Effect.sync(currentNanos),
    monotonicTimeNanosUnsafe: currentNanos,
    monotonicTimeNanos: Effect.sync(currentNanos),
    sleep: (duration) =>
      Effect.callback<void>((resume) => {
        const ms = Math.max(0, Math.round(Duration.toMillis(duration)));
        const timer = setTimeout(() => resume(Effect.void), ms);
        return Effect.sync(() => clearTimeout(timer));
      }),
  });
};

const makeRuntimeContextStub = (
  className: string,
  env: Record<string, string>,
): RuntimeContext["Service"] => ({
  Type: "Alakir.ObjectHost",
  id: className,
  env,
  set: () => Effect.succeed(""),
  get: <T>(key: string) => Effect.sync(() => env[key] as T),
});

const decodeRpcReply = (bytes: Uint8Array): Effect.Effect<unknown, unknown> =>
  Effect.try({
    try: () => JSON.parse(decoder.decode(bytes)) as unknown,
    catch: (e) => (e instanceof Error ? e : new Error(String(e))),
  });

const makeWorkerStub = (className: string, key: string): Stub =>
  new Proxy(
    {},
    {
      get: (_target, prop) => {
        if (typeof prop !== "string") return undefined;
        return (...args: unknown[]) =>
          Effect.gen(function* () {
            const ctx = yield* ActiveStepCallContext;
            if (!ctx) {
              return yield* Effect.die(
                new Error(
                  `ObjectHost stub call (${className}.${prop}) outside an active Alakir DO step`,
                ),
              );
            }
            const payload = encoder.encode(JSON.stringify({ method: prop, args }));
            const target: HostCallTarget =
              ctx.doClass === OBJECT_HOST_CLASS
                ? {
                    worker: ctx.workerName,
                    class: OBJECT_HOST_CLASS,
                    id: objectName(className, key),
                  }
                : { worker: ctx.workerName, class: className, id: key };
            const replyBytes = yield* Effect.tryPromise({
              try: () => ctx.hostCall(target, payload),
              catch: (e) => (e instanceof Error ? e : new Error(String(e))),
            });
            return yield* decodeRpcReply(replyBytes);
          });
      },
    },
  );

const makeClientStub = (client: DoClient, className: string, key: string): Stub =>
  new Proxy(
    {},
    {
      get: (_target, prop) => {
        if (typeof prop !== "string") return undefined;
        return (...args: unknown[]) => {
          const payload = encoder.encode(JSON.stringify({ method: prop, args }));
          const doId = objectName(className, key);
          return client.call(doId, payload).pipe(Effect.flatMap((res) => decodeRpcReply(res.payload)));
        };
      },
    },
  );

export interface AlakirObjectClassRegistry {
  readonly classes: Map<string, ObjectImpl>;
}

/**
 * Create an Alchemy `ObjectHost` Layer for inside a JS Worker (`WorkerRuntime::Js`):
 * records declared classes into `registry` and returns live cross-object `Namespace` stubs
 * routed through `DoRuntime`'s re-entrant `host_call` bridge across DO Shards.
 */
export const makeObjectHostLayer = (registry: AlakirObjectClassRegistry, hostName = "Alakir") => {
  const namespaces = new Map<string, Namespace>();
  const getOrMakeNamespace = (name: string): Namespace => {
    let ns = namespaces.get(name);
    if (!ns) {
      ns = { getByName: (key: string) => makeWorkerStub(name, key) };
      namespaces.set(name, ns);
    }
    return ns;
  };

  return Layer.succeed(ObjectHost, {
    name: hostName,
    declare: (name: string, impl: ObjectImpl) =>
      Effect.sync(() => {
        registry.classes.set(name, impl);
        return getOrMakeNamespace(name);
      }),
    lookup: (name: string) => (registry.classes.has(name) ? getOrMakeNamespace(name) : undefined),
  });
};

/**
 * Caller-side `ObjectHost` Layer for an `Alakir.Service` (or external client):
 * - Deploy-time (`__ALCHEMY_RUNTIME__ = false`): binds `worker`'s multiplexed `"Object"` DO class
 *   onto the calling `Alakir.Service` (ordering deploy + granting `capabilities.dos`).
 * - Runtime (`__ALCHEMY_RUNTIME__ = true`): routes `Namespace.getByName(key).method(...)` over
 *   `ALAKIR_SOCK` `/v1/do/<worker>/Object/<class>/<key>/call`.
 */
export const layerObjectHost = <Req = never>(
  worker: Worker | Effect.Effect<Worker, never, Req>,
): Layer.Layer<ObjectHost, never, CallDo | Req> =>
  Layer.effect(
    ObjectHost,
    Effect.gen(function* () {
      const client = yield* CallDo(worker, OBJECT_HOST_CLASS);
      const namespaces = new Map<string, Namespace>();
      const getOrMakeNamespace = (name: string): Namespace => {
        let ns = namespaces.get(name);
        if (!ns) {
          ns = { getByName: (key: string) => makeClientStub(client, name, key) };
          namespaces.set(name, ns);
        }
        return ns;
      };

      return {
        name: client.worker,
        declare: (name: string) => Effect.sync(() => getOrMakeNamespace(name)),
        lookup: (name: string) => getOrMakeNamespace(name),
      };
    }),
  );

/**
 * User-facing helper for defining a TypeScript Durable Object module that exports
 * Alchemy `ObjectHost` classes (or a `@alchemy.run/domain` `Model.layer(...)`) to run
 * natively on Alakir's RF=3 DO Shards.
 */
export const defineObjectWorker = <E, R>(
  setup: Effect.Effect<void, E, ObjectHost | R>,
): Effect.Effect<void, E, ObjectHost | R> => setup;

export class AlakirObjectWorkerRuntime {
  private readonly classes = new Map<string, ObjectImpl>();
  private initialized = false;
  private initPromise: Promise<void> | undefined;

  constructor(private readonly entrypoint: unknown) {}

  private async ensureInitialized(): Promise<void> {
    if (this.initialized) return;
    if (this.initPromise) return this.initPromise;

    this.initPromise = (async () => {
      const registry: AlakirObjectClassRegistry = { classes: this.classes };
      const hostLayer = makeObjectHostLayer(registry);

      if (Layer.isLayer(this.entrypoint)) {
        const scope = Effect.runSync(Scope.make());
        await Effect.runPromise(
          Layer.buildWithScope(
            (this.entrypoint as Layer.Layer<unknown, unknown, ObjectHost>).pipe(
              Layer.provide(hostLayer),
            ),
            scope,
          ),
        );
      } else if (Effect.isEffect(this.entrypoint)) {
        await Effect.runPromise(
          (this.entrypoint as Effect.Effect<unknown, unknown, ObjectHost>).pipe(
            Effect.provide(hostLayer),
          ),
        );
      } else if (typeof this.entrypoint === "object" && this.entrypoint !== null) {
        for (const [name, value] of Object.entries(this.entrypoint as Record<string, unknown>)) {
          if (Effect.isEffect(value)) {
            this.classes.set(name, value as ObjectImpl);
          }
        }
      }
      this.initialized = true;
    })();
    return this.initPromise;
  }

  private resolveClass(doClass: string, selfKeyId?: string | null): string {
    if (doClass === OBJECT_HOST_CLASS && selfKeyId) {
      const parsed = parseObjectName(selfKeyId);
      if (parsed) return parsed.className;
    }
    return doClass;
  }

  private buildInstanceEnv(
    className: string,
    kv: Map<string, unknown>,
    env: Record<string, string>,
    nowMs: number,
    cmds: unknown[],
    stepCallCtx?: ActiveStepCallContextShape,
  ) {
    const storage = makeInMemoryStorage(kv);
    const waitUntilEffects: Effect.Effect<void>[] = [];
    const callbackHandlers = new Map<
      string,
      (payload: unknown) => Effect.Effect<unknown, never, any>
    >();

    const objectState: ObjectStateShape = {
      storage,
      exclusive: <A, E, R>(eff: Effect.Effect<A, E, R>) => eff,
      waitUntil: (eff) =>
        Effect.sync(() => {
          waitUntilEffects.push(eff);
        }),
    };

    const callbacksService: Callbacks["Service"] = {
      make: <Payload, R>(
        name: string,
        handler: (payload: Payload) => Effect.Effect<unknown, never, R>,
      ) =>
        Effect.sync(() => {
          callbackHandlers.set(name, handler as (p: unknown) => Effect.Effect<unknown, never, any>);
          const tagFor = (id: string) => `${name}:${id}`;
          const keyFor = (id: string) => `${CALLBACK_KEY_PREFIX}${tagFor(id)}`;
          return {
            schedule: (id: string, options: CallbackScheduleOptions<Payload>) =>
              Effect.gen(function* () {
                const existing = kv.get(keyFor(id)) as PersistedCallbackJob | undefined;
                if (
                  options.progress !== undefined &&
                  existing?.progress !== undefined &&
                  options.progress < existing.progress
                ) {
                  return;
                }
                const resolved = yield* resolveCallbackSchedule(name, options, nowMs);
                const job: PersistedCallbackJob = {
                  callback: name,
                  id,
                  scheduledAt: resolved.at,
                  progress: options.progress,
                  recurrence: resolved.recurrence,
                  payload: options.payload,
                };
                kv.set(keyFor(id), job);
                cmds.push({
                  SetAlarm: {
                    fire_at_ms: resolved.at,
                    tag: tagFor(id),
                  },
                });
              }),
            cancel: (id: string) =>
              Effect.sync(() => {
                kv.delete(keyFor(id));
                cmds.push({ CancelAlarm: { tag: tagFor(id) } });
              }),
            getStatus: (id: string) =>
              Effect.sync((): CallbackStatus | undefined => {
                const job = kv.get(keyFor(id)) as PersistedCallbackJob | undefined;
                return job ? { scheduledAt: job.scheduledAt, progress: job.progress } : undefined;
              }),
          } satisfies Callback<Payload>;
        }) as unknown as Effect.Effect<Callback<Payload>, never, Exclude<R, Scope.Scope>>,
    };

    const instanceLayer = Layer.mergeAll(
      Layer.succeed(ObjectState, objectState),
      Layer.succeed(Callbacks, callbacksService),
      Layer.succeed(RuntimeContext, makeRuntimeContextStub(className, env)),
      Layer.succeed(ActiveStepCallContext, stepCallCtx),
      deterministicClockLayer(nowMs),
    );

    return { instanceLayer, callbackHandlers, waitUntilEffects, storage };
  }

  async step(input: StepInputWire, hostCall?: HostCallFn): Promise<StepOutputWire> {
    await this.ensureInitialized();
    const resolvedClass = this.resolveClass(input.class, input.ctx.self_key?.id);
    const impl = this.classes.get(resolvedClass);
    if (!impl) {
      throw new Error(
        `unknown ObjectHost class '${resolvedClass}' (registered: ${[...this.classes.keys()].join(", ")})`,
      );
    }

    const kv = decodeKvState(input.state);
    const cmds: unknown[] = [];
    const logs: LogEntryWire[] = [];
    const stepCallCtx =
      hostCall && input.ctx.self_key
        ? {
            workerName: input.ctx.self_key.worker,
            doClass: input.class,
            hostCall,
          }
        : undefined;
    const { instanceLayer, callbackHandlers, waitUntilEffects } = this.buildInstanceEnv(
      resolvedClass,
      kv,
      input.ctx.env ?? {},
      input.ctx.now_ms,
      cmds,
      stepCallCtx,
    );

    const run = Effect.gen(function* () {
      const methods = yield* impl;
      const msg = input.msg;

      if ("Call" in msg) {
        const call = msg.Call;
        const text = decoder.decode(new Uint8Array(call.payload ?? []));
        const rpc = JSON.parse(text) as { method: string; args?: unknown[] };
        const fn = methods[rpc.method];
        if (typeof fn !== "function") {
          const errPayload = encoder.encode(
            JSON.stringify({
              [DefectTag]: `method '${rpc.method}' not found on ${resolvedClass}`,
            }),
          );
          cmds.push({ ReplyCall: { call_id: call.call_id, payload: Array.from(errPayload) } });
          return;
        }
        const raw = (fn as (...a: unknown[]) => unknown)(...(rpc.args ?? []));
        const result = Effect.isEffect(raw)
          ? yield* (raw as Effect.Effect<unknown, unknown, any>).pipe(
              Effect.catchCause((cause) =>
                Effect.succeed({ [DefectTag]: Cause.pretty(cause) }),
              ),
            )
          : raw;
        const encoded = encoder.encode(JSON.stringify(result ?? null));
        cmds.push({ ReplyCall: { call_id: call.call_id, payload: Array.from(encoded) } });
      } else if ("Cast" in msg) {
        const text = decoder.decode(new Uint8Array(msg.Cast.payload ?? []));
        const rpc = JSON.parse(text) as { method: string; args?: unknown[] };
        const fn = methods[rpc.method];
        if (typeof fn === "function") {
          const raw = (fn as (...a: unknown[]) => unknown)(...(rpc.args ?? []));
          if (Effect.isEffect(raw)) {
            yield* (raw as Effect.Effect<unknown, unknown, any>).pipe(
              Effect.catchCause((cause) =>
                Effect.sync(() => {
                  logs.push({ level: "error", message: Cause.pretty(cause) });
                }),
              ),
            );
          }
        }
      } else if ("Alarm" in msg) {
        const tag = msg.Alarm.tag;
        const jobKey = `${CALLBACK_KEY_PREFIX}${tag}`;
        const job = kv.get(jobKey) as PersistedCallbackJob | undefined;
        if (job) {
          kv.delete(jobKey);
          const handler = callbackHandlers.get(job.callback);
          if (handler) {
            yield* handler(job.payload).pipe(
              Effect.catchCause((cause) =>
                Effect.sync(() => {
                  logs.push({ level: "error", message: Cause.pretty(cause) });
                }),
              ),
            );
          }
          if (job.recurrence && "every" in job.recurrence) {
            const nextAt = msg.Alarm.fired_at_ms + job.recurrence.every;
            kv.set(jobKey, { ...job, scheduledAt: nextAt });
            cmds.push({ SetAlarm: { fire_at_ms: nextAt, tag } });
          }
        }
      } else if ("Http" in msg) {
        const req = msg.Http;
        const bodyText = decoder.decode(new Uint8Array(req.body ?? []));
        const jsonBody =
          req.method === "GET"
            ? Object.fromEntries(
                [...kv.entries()].filter(([k]) => !k.startsWith(CALLBACK_KEY_PREFIX)),
              )
            : { ok: true, received: bodyText };
        cmds.push({
          ReplyHttp: {
            req_id: req.id,
            response: {
              status: 200,
              headers: { "content-type": "application/json" },
              body: Array.from(encoder.encode(JSON.stringify(jsonBody))),
            },
          },
        });
      }

      for (const bg of waitUntilEffects) {
        yield* bg.pipe(
          Effect.catchCause((cause) =>
            Effect.sync(() => {
              logs.push({ level: "error", message: Cause.pretty(cause) });
            }),
          ),
        );
      }
    }).pipe(Effect.provide(instanceLayer), Effect.scoped);

    await Effect.runPromise(run as unknown as Effect.Effect<void, unknown, never>);

    return {
      state: encodeKvState(kv),
      cmds,
      logs,
    };
  }

  async view(input: ViewInputWire): Promise<ViewOutputWire> {
    await this.ensureInitialized();
    const kv = decodeKvState(input.state);
    const visible: Record<string, unknown> = {};
    for (const [k, v] of kv.entries()) {
      if (!k.startsWith(CALLBACK_KEY_PREFIX)) visible[k] = v;
    }
    return {
      response: {
        status: 200,
        headers: { "content-type": "application/json" },
        body: Array.from(encoder.encode(JSON.stringify(visible))),
      },
      logs: [],
    };
  }
}

export { CallbackError };
