import * as Alchemy from "alchemy";
import * as Alakir from "@alchemy.run/alakir";
import * as Effect from "effect/Effect";
import Api from "./src/api.ts";
import { ApiBanner, NotesDb, ObjectsWorker, TodoDomainWorker } from "./src/resources.ts";

export default Alchemy.Stack(
  "notes-app",
  {
    providers: Alakir.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const db = yield* NotesDb;
    const secret = yield* ApiBanner;
    const objects = yield* ObjectsWorker;
    const todoDomain = yield* TodoDomainWorker;
    const api = yield* Api;

    return {
      database: db.name,
      secret: secret.name,
      objectsWorker: objects.name,
      objectsRuntime: objects.runtime,
      todoDomainWorker: todoDomain.name,
      service: api.name,
      generation: api.generation,
      bundleDigest: api.bundleDigest,
    };
  }),
);
