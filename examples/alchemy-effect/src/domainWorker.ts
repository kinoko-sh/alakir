import * as DomainAlakir from "@alchemy.run/alakir/Domain";
import * as Layer from "effect/Layer";
import { TodoModel } from "./domain.ts";

/**
 * Hosts the entire `@alchemy.run/domain` `TodoModel` (Todo aggregate + TodoSummary view)
 * natively on Alakir's RF=3 DO Shards (`WorkerRuntime::Js`) with zero platform boilerplate.
 */
export default TodoModel.layer(Layer.empty).pipe(
  Layer.provide(DomainAlakir.layerDurableObjects()),
);
