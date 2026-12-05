import * as Alakir from "@alchemy.run/alakir";
import { makeCallback } from "alchemy/Callback";
import { ObjectHost, ObjectState } from "alchemy/Workers/ObjectHost";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";

/**
 * TypeScript Durable Object running natively on Alakir's RF=3 DO Shards (`WorkerRuntime::Js`):
 * - Uses Alchemy's portable `ObjectHost` + `ObjectState.storage` (transactional KV committed as 4 KiB page diffs)
 * - Uses Alchemy's `makeCallback` backed by Alakir's durable `Cmd::SetAlarm` / `Msg::Alarm`
 * - Uses Effect's deterministic `Clock` pinned to Alakir's `ctx.now_ms`
 */
export default Alakir.defineObjectWorker(
  Effect.gen(function* () {
    const host = yield* ObjectHost;

    yield* host.declare(
      "NoteCounter",
      Effect.gen(function* () {
        const { storage } = yield* ObjectState;

        const onAudit = yield* makeCallback(
          "audit",
          Effect.fn(function* ({ noteId }: { readonly noteId: number }) {
            const audits = (yield* storage.get<number>("auditCount")) ?? 0;
            yield* storage.put({
              auditCount: audits + 1,
              lastAuditedNote: noteId,
            });
          }),
        );

        return {
          record: (noteId: number) =>
            Effect.gen(function* () {
              const nowMs = yield* Clock.currentTimeMillis;
              const next = yield* storage.transaction(
                Effect.gen(function* () {
                  const prev = (yield* storage.get<number>("count")) ?? 0;
                  const updated = prev + 1;
                  yield* storage.put({ count: updated, lastNoteId: noteId, updatedAtMs: nowMs });
                  return updated;
                }),
              );
              // Schedule a durable Alakir DO Shard alarm 250ms in the future.
              yield* onAudit.schedule("latest", {
                after: "250 millis",
                payload: { noteId },
              });
              return { count: next, lastNoteId: noteId, updatedAtMs: nowMs };
            }),

          stats: () =>
            Effect.gen(function* () {
              const count = (yield* storage.get<number>("count")) ?? 0;
              const auditCount = (yield* storage.get<number>("auditCount")) ?? 0;
              const lastAuditedNote = (yield* storage.get<number>("lastAuditedNote")) ?? null;
              const updatedAtMs = (yield* storage.get<number>("updatedAtMs")) ?? null;
              return { count, auditCount, lastAuditedNote, updatedAtMs };
            }),
        };
      }),
    );
  }),
);
