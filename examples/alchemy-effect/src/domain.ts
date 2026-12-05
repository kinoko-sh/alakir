import * as Domain from "@alchemy.run/domain";
import * as Schema from "effect/Schema";

export const TodoId = Schema.String;

// ── Events ──

export class TodoCreated extends Domain.Event("TodoCreated", {
  title: Schema.String,
}) {}

export class TodoCompleted extends Domain.Event("TodoCompleted", {}) {}

// ── Rejections ──

export class TodoAlreadyExists extends Domain.Rejection("TodoAlreadyExists", {
  todoId: TodoId,
}) {}

export class TodoNotFound extends Domain.Rejection("TodoNotFound", {
  todoId: TodoId,
}) {}

export class AlreadyCompleted extends Domain.Rejection("AlreadyCompleted", {
  todoId: TodoId,
}) {}

// ── Commands ──

export class CreateTodo extends Domain.Command("CreateTodo", {
  input: { todoId: TodoId, title: Schema.String },
  events: [TodoCreated],
  rejects: [TodoAlreadyExists],
}) {}

export class CompleteTodo extends Domain.Command("CompleteTodo", {
  input: { todoId: TodoId },
  events: [TodoCompleted],
  rejects: [TodoNotFound, AlreadyCompleted],
}) {}

// ── Aggregate ──

const TodoState = Schema.Union([
  Schema.Struct({ _tag: Schema.Literal("Empty") }),
  Schema.Struct({
    _tag: Schema.Literal("Open"),
    title: Schema.String,
  }),
  Schema.Struct({
    _tag: Schema.Literal("Done"),
    title: Schema.String,
  }),
]);

export class Todo extends Domain.Aggregate("Todo", {
  id: TodoId,
  state: TodoState,
  initial: { _tag: "Empty" as const },
  commands: [CreateTodo, CompleteTodo],
  keyOf: (cmd) => cmd.todoId,
  decide: {
    CreateTodo: (state, cmd) =>
      state._tag !== "Empty"
        ? new TodoAlreadyExists({ todoId: cmd.todoId })
        : [new TodoCreated({ title: cmd.title })],
    CompleteTodo: (state, cmd) => {
      if (state._tag === "Empty") return new TodoNotFound({ todoId: cmd.todoId });
      if (state._tag === "Done") return new AlreadyCompleted({ todoId: cmd.todoId });
      return [new TodoCompleted()];
    },
  },
  evolve: {
    TodoCreated: (_state, e) => ({ _tag: "Open" as const, title: e.title }),
    TodoCompleted: (state) =>
      state._tag === "Open" ? { _tag: "Done" as const, title: state.title } : state,
  },
}) {}

// ── View (read model updated via cross-object Aggregate -> View delivery) ──

const TodoSummaryState = Schema.Struct({
  title: Schema.String,
  completed: Schema.Boolean,
  eventsSeen: Schema.Number,
});

export class TodoSummary extends Domain.View("TodoSummary", {
  from: [Todo],
  key: Todo,
  state: TodoSummaryState,
  initial: { title: "", completed: false, eventsSeen: 0 },
  evolve: {
    TodoCreated: (v, e) => ({
      title: e.title,
      completed: false,
      eventsSeen: v.eventsSeen + 1,
    }),
    TodoCompleted: (v) => ({
      ...v,
      completed: true,
      eventsSeen: v.eventsSeen + 1,
    }),
  },
}) {}

// ── Model ──

export class TodoModel extends Domain.Model("TodoModel", {
  aggregates: [Todo],
  views: [TodoSummary],
}) {}
