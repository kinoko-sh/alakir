import * as Alakir from "@alchemy.run/alakir";
import * as DomainAlakir from "@alchemy.run/alakir/Domain";
import { Stage } from "alchemy/Stage";
import * as Effect from "effect/Effect";
import { HttpServerRequest } from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { CompleteTodo, CreateTodo, Todo, TodoModel, TodoSummary } from "./domain.ts";
import {
  ApiBanner,
  isPreviewStage,
  NotesBranch,
  NotesDb,
  ObjectsWorker,
  TodoDomainWorker,
} from "./resources.ts";

const TodoModelClientLive = TodoModel.layer(Layer.empty).pipe(
  Layer.provide(DomainAlakir.layerDurableObjects()),
  Layer.provide(Alakir.layerObjectHost(TodoDomainWorker)),
);

const routeHost = process.env.ALAKIR_ROUTE_HOST ?? "{stage}.notes.local";

export default class Api extends Alakir.Service<Api>()(
  "Api",
  {
    main: import.meta.url,
    routes: [{ host: routeHost, pathPrefix: "/" }],
    healthcheck: { path: "/health" },
  },
  Effect.gen(function* () {
    const stage = yield* Stage;
    const preview = isPreviewStage(stage);

    // Construction phase:
    // - At deploy-time: registers Alakir Capabilities (`databases`, `cas`, `secrets`, `dos`).
    // - At runtime:     hands back live ALAKIR_SOCK clients.
    const db = preview
      ? yield* Alakir.ConnectDatabase(NotesBranch)
      : yield* Alakir.ConnectDatabase(NotesDb);
    const cas = yield* Alakir.ReadWriteCas();
    const banner = yield* Alakir.GetSecret(ApiBanner);
    const counter = yield* Alakir.CallDo(ObjectsWorker, "NoteCounter");
    const todos = yield* Todo;
    const todoSummary = yield* TodoSummary;

    let schemaReady = false;
    const ensureSchema = Effect.gen(function* () {
      if (schemaReady) return;
      yield* db.sql(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, cas_digest TEXT NOT NULL)",
      );
      schemaReady = true;
    });

    return {
      fetch: Effect.gen(function* () {
        const req = yield* HttpServerRequest;
        const url = new URL(req.url, "http://notes.local");

        if (req.method === "GET" && url.pathname === "/health") {
          return yield* HttpServerResponse.json({
            ok: true,
            stage,
            branch: db.branch,
            banner: yield* banner.value,
          });
        }

        if (req.method === "GET" && url.pathname === "/stats") {
          const live = yield* counter.rpc("global", "stats");
          const snap = yield* counter.view("global");
          return yield* HttpServerResponse.json({
            lsn: live.lsn,
            stats: live.value,
            view: snap.value,
          });
        }

        if (req.method === "POST" && url.pathname === "/todos") {
          const payload = (yield* req.json) as { id?: string; title?: string };
          const todoId = String(payload.id ?? `todo-${Date.now()}`);
          const title = String(payload.title ?? "Untitled");
          return yield* todos.send(new CreateTodo({ todoId, title })).pipe(
            Effect.flatMap((receipt) =>
              HttpServerResponse.json(
                {
                  id: todoId,
                  stream: receipt.stream,
                  version: receipt.version,
                  events: receipt.events,
                },
                { status: 201 },
              ),
            ),
            Effect.catchTag("TodoAlreadyExists", (err) =>
              HttpServerResponse.json(
                { error: err._tag, todoId: err.todoId },
                { status: 409 },
              ),
            ),
          );
        }

        const completeMatch =
          req.method === "POST" ? /^\/todos\/([^/]+)\/complete$/.exec(url.pathname) : null;
        if (completeMatch) {
          const todoId = decodeURIComponent(completeMatch[1]!);
          return yield* todos.send(new CompleteTodo({ todoId })).pipe(
            Effect.flatMap((receipt) =>
              HttpServerResponse.json({
                id: todoId,
                stream: receipt.stream,
                version: receipt.version,
                events: receipt.events,
              }),
            ),
            Effect.catchTag("TodoNotFound", (err) =>
              HttpServerResponse.json(
                { error: err._tag, todoId: err.todoId },
                { status: 404 },
              ),
            ),
            Effect.catchTag("AlreadyCompleted", (err) =>
              HttpServerResponse.json(
                { error: err._tag, todoId: err.todoId },
                { status: 409 },
              ),
            ),
          );
        }

        const todoGetMatch = req.method === "GET" ? /^\/todos\/([^/]+)$/.exec(url.pathname) : null;
        if (todoGetMatch) {
          const todoId = decodeURIComponent(todoGetMatch[1]!);
          const minVersionParam = url.searchParams.get("minVersion");
          const atLeast =
            minVersionParam !== null
              ? { stream: `Todo/${todoId}`, version: Number(minVersionParam) }
              : undefined;
          const summary = yield* todoSummary.get(Todo.ref(todoId), atLeast ? { atLeast } : undefined);
          if (Option.isNone(summary)) {
            return yield* HttpServerResponse.json({ error: "not_found", id: todoId }, { status: 404 });
          }
          return yield* HttpServerResponse.json({
            id: todoId,
            summary: summary.value,
          });
        }

        if (req.method === "GET" && url.pathname === "/notes") {
          yield* ensureSchema;
          const res = yield* db.sql("SELECT id, body, cas_digest FROM notes ORDER BY id");
          return yield* HttpServerResponse.json({ notes: res.rows });
        }

        if (req.method === "POST" && url.pathname === "/notes") {
          yield* ensureSchema;
          const payload = (yield* req.json) as { id?: number; body?: string };
          const id = Number(payload.id ?? Date.now() % 1_000_000);
          const body = String(payload.body ?? "");
          const safeBody = body.replaceAll("'", "''");
          const stored = yield* cas.put(new TextEncoder().encode(body));
          yield* db.sql(
            `INSERT INTO notes (id, body, cas_digest) VALUES (${id}, '${safeBody}', '${stored.digest}')`,
          );
          const recorded = yield* counter.rpc<{ count: number }>("global", "record", id);
          return yield* HttpServerResponse.json(
            {
              id,
              body,
              digest: stored.digest,
              banner: yield* banner.value,
              counterLsn: recorded.lsn,
              count: recorded.value.count,
            },
            { status: 201 },
          );
        }

        return HttpServerResponse.text("not found", { status: 404 });
      }).pipe(Effect.orDie),
    };
  }).pipe(Effect.provide(TodoModelClientLive)),
) {}
