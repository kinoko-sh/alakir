import * as readline from "node:readline";
import {
  AlakirObjectWorkerRuntime,
  type HostCallFn,
  type StepInputWire,
  type ViewInputWire,
} from "./ObjectHost.ts";

type IncomingLine =
  | { readonly id: number; readonly op: "step"; readonly input: StepInputWire }
  | { readonly id: number; readonly op: "view"; readonly input: ViewInputWire }
  | {
      readonly host_res:
        | { readonly id: number; readonly ok: number[] }
        | { readonly id: number; readonly err: string };
    };

/**
 * Multiplexed stdin/stdout NDJSON runtime driver for `WorkerRuntime::Js` inside Alakir's `DoRuntime`.
 *
 * Supports concurrent `step`/`view` invocations AND bidirectional re-entrant `host_call`/`host_res`
 * cross-object RPCs (e.g. `@alchemy.run/domain` Aggregate -> View event delivery across DO Shards).
 */
export const runObjectWorker = (entrypoint: unknown): void => {
  const runtime = new AlakirObjectWorkerRuntime(entrypoint);
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  let nextHostCallId = 1;
  const pendingHostCalls = new Map<
    number,
    { resolve: (bytes: Uint8Array) => void; reject: (err: Error) => void }
  >();
  let inflightSteps = 0;
  let closed = false;

  const writeLine = (obj: unknown) => {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  };

  const makeHostCall = (stepId: number): HostCallFn => {
    return (target, payload, timeoutMs) =>
      new Promise<Uint8Array>((resolve, reject) => {
        const callId = nextHostCallId++;
        pendingHostCalls.set(callId, { resolve, reject });
        writeLine({
          host_call: {
            id: callId,
            step_id: stepId,
            target,
            payload: Array.from(payload),
            timeout_ms: timeoutMs ?? null,
          },
        });
      });
  };

  const maybeExit = () => {
    if (closed && inflightSteps === 0) {
      process.exit(0);
    }
  };

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg: IncomingLine;
    try {
      msg = JSON.parse(trimmed) as IncomingLine;
    } catch {
      return;
    }

    if ("host_res" in msg) {
      const res = msg.host_res;
      const waiter = pendingHostCalls.get(res.id);
      if (waiter) {
        pendingHostCalls.delete(res.id);
        if ("ok" in res) {
          waiter.resolve(new Uint8Array(res.ok));
        } else {
          waiter.reject(new Error(res.err));
        }
      }
      return;
    }

    inflightSteps += 1;
    void (async () => {
      try {
        if (msg.op === "step") {
          const ok = await runtime.step(msg.input, makeHostCall(msg.id));
          writeLine({ id: msg.id, ok });
        } else if (msg.op === "view") {
          const ok = await runtime.view(msg.input);
          writeLine({ id: msg.id, ok });
        } else {
          writeLine({ id: (msg as { id: number }).id, err: "unknown op" });
        }
      } catch (err) {
        const errMsg = err instanceof Error ? (err.stack ?? err.message) : String(err);
        writeLine({ id: msg.id, err: errMsg });
      } finally {
        inflightSteps -= 1;
        maybeExit();
      }
    })();
  });

  rl.on("close", () => {
    closed = true;
    for (const [, waiter] of pendingHostCalls) {
      waiter.reject(new Error("worker stdin closed"));
    }
    pendingHostCalls.clear();
    maybeExit();
  });
};
