import * as Alchemy from "alchemy";
import { Stage } from "alchemy/Stage";
import * as Alakir from "@alchemy.run/alakir";
import * as Effect from "effect/Effect";
import Api from "./src/api.ts";
import {
  ApiBanner,
  isPreviewStage,
  NotesBranch,
  NotesDb,
  ObjectsWorker,
  TodoDomainWorker,
} from "./src/resources.ts";

export default Alchemy.Stack(
  "notes-app",
  {
    providers: Alakir.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const stage = yield* Stage;
    const preview = isPreviewStage(stage);

    const dbInfo = preview
      ? yield* NotesBranch.pipe(
          Effect.map((b) => ({ database: b.database, branch: b.name })),
        )
      : yield* NotesDb.pipe(
          Effect.map((d) => ({ database: d.name, branch: "main" })),
        );

    const secret = yield* ApiBanner;
    const objects = yield* ObjectsWorker;
    const todoDomain = yield* TodoDomainWorker;
    const api = yield* Api;

    return {
      stage,
      database: dbInfo.database,
      branch: dbInfo.branch,
      secret: secret.name,
      objectsWorker: objects.name,
      objectsRuntime: objects.runtime,
      todoDomainWorker: todoDomain.name,
      service: api.name,
      url: api.url,
      generation: api.generation,
      bundleDigest: api.bundleDigest,
    };
  }),
);
