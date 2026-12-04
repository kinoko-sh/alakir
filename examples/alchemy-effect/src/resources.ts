import * as Alakir from "@alchemy.run/alakir";
import * as Redacted from "effect/Redacted";

export const NotesDb = Alakir.Database("notes", {
  name: "notes",
});

export const ApiBanner = Alakir.Secret("api-banner", {
  name: "alchemy-api-banner",
  value: Redacted.make("hello-from-alakir-alchemy"),
});

export const ObjectsWorker = Alakir.Worker("notes-objects", {
  name: "notes-objects",
  main: new URL("./objects.ts", import.meta.url).href,
  doClasses: ["NoteCounter"],
});

export const TodoDomainWorker = Alakir.Worker("todo-domain", {
  name: "todo-domain",
  main: new URL("./domainWorker.ts", import.meta.url).href,
  doClasses: [Alakir.OBJECT_HOST_CLASS],
});
