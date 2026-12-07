import * as Alakir from "@alchemy.run/alakir";
import * as Redacted from "effect/Redacted";

export const NotesDb = Alakir.Database("notes", {
  name: "notes",
});

/** Copy-on-write Mini-Neon branch of `notes` (`main`) for non-prod preview stages. */
export const NotesBranch = Alakir.DatabaseBranch("notes-branch", {
  database: "notes",
  parent: "main",
});

export const ApiBanner = Alakir.Secret("api-banner", {
  value: Redacted.make("hello-from-alakir-alchemy"),
});

export const ObjectsWorker = Alakir.Worker("notes-objects", {
  main: new URL("./objects.ts", import.meta.url).href,
  doClasses: ["NoteCounter"],
});

export const TodoDomainWorker = Alakir.Worker("todo-domain", {
  main: new URL("./domainWorker.ts", import.meta.url).href,
  doClasses: [Alakir.OBJECT_HOST_CLASS],
});

/** Preview stages fork a CoW Mini-Neon branch instead of owning/deleting the primary `notes` DB. */
export const isPreviewStage = (stage: string): boolean =>
  stage !== "prod" && stage !== "main" && !stage.startsWith("test_");
