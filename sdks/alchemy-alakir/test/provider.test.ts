import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as Alakir from "../src/index.ts";

const REPO_ROOT = resolve(import.meta.dir, "../../..");
const EXAMPLE_DIR = resolve(REPO_ROOT, "examples/alchemy-effect");
const ALAKIR_BIN = resolve(REPO_ROOT, "target/debug/alakir");

describe("Alakir Alchemy provider E2E lifecycle", () => {
  const workDir = mkdtempSync(join(tmpdir(), "alakir-alchemy-test-"));
  const dataDir = join(workDir, "data");
  const homeDir = join(workDir, "home");
  const token = "test-alchemy-token";
  const apiPort = 17500 + Math.floor(Math.random() * 400);
  const peerPort = apiPort + 1;
  const httpPort = apiPort + 100;
  const apiUrl = `http://127.0.0.1:${apiPort}`;

  let daemon: ReturnType<typeof Bun.spawn> | undefined;

  const runAlchemy = async (...args: string[]) => {
    const proc = Bun.spawn(
      ["bun", "./node_modules/alchemy/bin/alchemy.js", ...args],
      {
        cwd: EXAMPLE_DIR,
        env: {
          ...process.env,
          HOME: homeDir,
          ALAKIR_API: apiUrl,
          ALAKIR_TOKEN: token,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    const [stdout, stderr, code] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return { stdout, stderr, code };
  };

  const waitHealth = async (host: string) => {
    let status = 0;
    let body = "";
    for (let i = 0; i < 40; i++) {
      const resp = await fetch(`http://127.0.0.1:${httpPort}/health`, {
        headers: { Host: host },
      });
      status = resp.status;
      body = await resp.text();
      if (status === 200) return { status, body };
      await Bun.sleep(200);
    }
    return { status, body };
  };

  beforeAll(async () => {
    const init = Bun.spawnSync([
      ALAKIR_BIN,
      "init",
      "--data-dir",
      dataDir,
      "--addr",
      `127.0.0.1:${apiPort}`,
      "--peer-addr",
      `127.0.0.1:${peerPort}`,
      "--init-api-token",
      token,
    ]);
    if (init.exitCode !== 0) {
      throw new Error(`alakir init failed: ${init.stderr.toString()}`);
    }

    daemon = Bun.spawn(
      [
        ALAKIR_BIN,
        "daemon",
        "--data-dir",
        dataDir,
        "--local-exec",
        "--ingress-http",
        `127.0.0.1:${httpPort}`,
        "--no-temporal",
      ],
      {
        env: { ...process.env, ALAKIR_ALLOW_UNSAFE_JS_WORKERS: "1" },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    // Wait for Raft leader readiness.
    for (let i = 0; i < 60; i++) {
      try {
        const res = await fetch(`${apiUrl}/v1/state`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.ok) {
          const st = (await res.json()) as { leader_ready?: boolean };
          if (st.leader_ready) return;
        }
      } catch {}
      await Bun.sleep(100);
    }
    throw new Error("timed out waiting for alakir daemon");
  });

  afterAll(() => {
    daemon?.kill();
    rmSync(workDir, { recursive: true, force: true });
    rmSync(join(EXAMPLE_DIR, ".alchemy"), { recursive: true, force: true });
  });

  test("deploy prod + preview CoW branch -> live HTTP (Mini-Neon + CAS + Secret + Domain DOs) -> destroy", async () => {
    // Configure cluster control host so default routes auto-derive `<stage>.<app>.<control_host>`!
    const kvPut = await fetch(`${apiUrl}/v1/kv/system/control_host`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        value: Array.from(new TextEncoder().encode("alakir.dziban.net")),
        expected_version: null,
      }),
    });
    expect(kvPut.status).toBe(200);

    const prodStage = "prod";
    const prodHost = "prod.notes-app.alakir.dziban.net";
    const previewStage = "feat-preview";
    const previewHost = "feat-preview.notes-app.alakir.dziban.net";

    // 1. Deploy primary `prod` stage.
    const deployProd = await runAlchemy("deploy", "--yes", "--stage", prodStage);
    expect(deployProd.code, deployProd.stderr + "\n" + deployProd.stdout).toBe(0);

    // 2. Wait for live Effect service behind Alakir Edge Ingress.
    const prodHealth = await waitHealth(prodHost);
    expect(prodHealth.status).toBe(200);
    expect(JSON.parse(prodHealth.body)).toEqual({
      ok: true,
      stage: "prod",
      branch: "main",
      banner: "hello-from-alakir-alchemy",
    });

    // 2b. Verify first-class `app` and `environment` metadata on Service and Workers.
    const svcInfo = (await (
      await fetch(`${apiUrl}/v1/services/notes-app-prod-api`, {
        headers: { Authorization: `Bearer ${token}` },
      })
    ).json()) as { spec?: { app?: string; environment?: string } };
    expect(svcInfo.spec?.app).toBe("notes-app");
    expect(svcInfo.spec?.environment).toBe("prod");

    const workerInfo = (await (
      await fetch(`${apiUrl}/v1/workers/notes-app-prod-todo-domain`, {
        headers: { Authorization: `Bearer ${token}` },
      })
    ).json()) as { app?: string; environment?: string };
    expect(workerInfo.app).toBe("notes-app");
    expect(workerInfo.environment).toBe("prod");

    // 3. Exercise Mini-Neon SQL + S3 CAS + Secret + TS ObjectHost DO over ALAKIR_SOCK.
    const postRes = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      method: "POST",
      headers: { Host: prodHost, "Content-Type": "application/json" },
      body: JSON.stringify({ id: 42, body: "tested via alchemy" }),
    });
    expect(postRes.status).toBe(201);
    const created = (await postRes.json()) as {
      id: number;
      digest: string;
      count: number;
      counterLsn: number;
    };
    expect(created.id).toBe(42);
    expect(created.digest.startsWith("sha256:")).toBe(true);
    expect(created.count).toBe(1);
    expect(created.counterLsn).toBeGreaterThanOrEqual(1);

    const listRes = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      headers: { Host: prodHost },
    });
    expect(listRes.status).toBe(200);
    const listed = (await listRes.json()) as { notes: string[][] };
    expect(listed.notes).toEqual([["42", "tested via alchemy", created.digest]]);

    // 3b. Wait for the durable Alakir DO Shard alarm (`onAudit` scheduled +250ms) to fire!
    let statsBody: {
      lsn: number;
      stats: { count: number; auditCount: number; lastAuditedNote: number | null };
      view: { count?: number; auditCount?: number; lastAuditedNote?: number };
    } | null = null;
    for (let i = 0; i < 20; i++) {
      const statsRes = await fetch(`http://127.0.0.1:${httpPort}/stats`, {
        headers: { Host: prodHost },
      });
      expect(statsRes.status).toBe(200);
      statsBody = (await statsRes.json()) as typeof statsBody;
      if (statsBody && statsBody.stats.auditCount >= 1) break;
      await Bun.sleep(150);
    }
    expect(statsBody?.stats.count).toBe(1);
    expect(statsBody?.stats.auditCount).toBe(1);
    expect(statsBody?.stats.lastAuditedNote).toBe(42);
    expect(statsBody?.view.lastAuditedNote).toBe(42);

    // 3c. Exercise full @alchemy.run/domain Aggregate + View cross-object event delivery
    // natively on Alakir RF=3 DO Shards (TodoAggregate -> TodoSummaryView via host_call)!
    const createTodoRes = await fetch(`http://127.0.0.1:${httpPort}/todos`, {
      method: "POST",
      headers: { Host: prodHost, "Content-Type": "application/json" },
      body: JSON.stringify({ id: "t-1", title: "Ship Alchemy Domain on Alakir" }),
    });
    expect(createTodoRes.status, await createTodoRes.clone().text()).toBe(201);
    const createdTodo = (await createTodoRes.json()) as {
      id: string;
      stream: string;
      version: number;
      events: { _tag: string; title?: string }[];
    };
    expect(createdTodo.id).toBe("t-1");
    expect(createdTodo.stream).toBe("Todo/t-1");
    expect(createdTodo.version).toBe(1);
    expect(createdTodo.events[0]?._tag).toBe("TodoCreated");

    const summary1Res = await fetch(`http://127.0.0.1:${httpPort}/todos/t-1?minVersion=1`, {
      headers: { Host: prodHost },
    });
    expect(summary1Res.status, await summary1Res.clone().text()).toBe(200);
    const summary1 = (await summary1Res.json()) as {
      id: string;
      summary: { title: string; completed: boolean; eventsSeen: number };
    };
    expect(summary1.summary).toEqual({
      title: "Ship Alchemy Domain on Alakir",
      completed: false,
      eventsSeen: 1,
    });

    const complete1Res = await fetch(`http://127.0.0.1:${httpPort}/todos/t-1/complete`, {
      method: "POST",
      headers: { Host: prodHost },
    });
    expect(complete1Res.status, await complete1Res.clone().text()).toBe(200);
    const completed1 = (await complete1Res.json()) as { version: number };
    expect(completed1.version).toBe(2);

    const complete2Res = await fetch(`http://127.0.0.1:${httpPort}/todos/t-1/complete`, {
      method: "POST",
      headers: { Host: prodHost },
    });
    expect(complete2Res.status).toBe(409);
    const rejected = (await complete2Res.json()) as { error: string; todoId: string };
    expect(rejected).toEqual({ error: "AlreadyCompleted", todoId: "t-1" });

    const summary2Res = await fetch(`http://127.0.0.1:${httpPort}/todos/t-1?minVersion=2`, {
      headers: { Host: prodHost },
    });
    expect(summary2Res.status, await summary2Res.clone().text()).toBe(200);
    const summary2 = (await summary2Res.json()) as {
      id: string;
      summary: { title: string; completed: boolean; eventsSeen: number };
    };
    expect(summary2.summary).toEqual({
      title: "Ship Alchemy Domain on Alakir",
      completed: true,
      eventsSeen: 2,
    });

    // 4. Deploy preview branch stage (`feat-preview`): forks Mini-Neon CoW branch from `main`!
    const deployPreview = await runAlchemy("deploy", "--yes", "--stage", previewStage);
    expect(deployPreview.code, deployPreview.stderr + "\n" + deployPreview.stdout).toBe(0);

    const previewHealth = await waitHealth(previewHost);
    expect(previewHealth.status).toBe(200);
    expect(JSON.parse(previewHealth.body)).toEqual({
      ok: true,
      stage: "feat-preview",
      branch: "feat-preview",
      banner: "hello-from-alakir-alchemy",
    });

    const previewSvcInfo = (await (
      await fetch(`${apiUrl}/v1/services/notes-app-feat-preview-api`, {
        headers: { Authorization: `Bearer ${token}` },
      })
    ).json()) as { spec?: { app?: string; environment?: string } };
    expect(previewSvcInfo.spec?.app).toBe("notes-app");
    expect(previewSvcInfo.spec?.environment).toBe("feat-preview");

    // Preview branch immediately inherits `prod` note 42 via zero-copy CoW fork!
    const previewList1 = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      headers: { Host: previewHost },
    });
    expect(previewList1.status).toBe(200);
    expect(((await previewList1.json()) as { notes: string[][] }).notes).toEqual([
      ["42", "tested via alchemy", created.digest],
    ]);

    // Write note 99 on preview branch -> visible ONLY on preview, NOT on prod!
    const previewPost = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      method: "POST",
      headers: { Host: previewHost, "Content-Type": "application/json" },
      body: JSON.stringify({ id: 99, body: "only on preview branch" }),
    });
    expect(previewPost.status).toBe(201);
    const createdPreview = (await previewPost.json()) as { digest: string };

    const previewList2 = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      headers: { Host: previewHost },
    });
    expect(((await previewList2.json()) as { notes: string[][] }).notes).toEqual([
      ["42", "tested via alchemy", created.digest],
      ["99", "only on preview branch", createdPreview.digest],
    ]);

    const prodListAfterPreview = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      headers: { Host: prodHost },
    });
    expect(((await prodListAfterPreview.json()) as { notes: string[][] }).notes).toEqual([
      ["42", "tested via alchemy", created.digest],
    ]);

    // 5. Destroy preview stage -> removes ONLY branch + preview resources; prod stays intact!
    const destroyPreview = await runAlchemy("destroy", "--yes", "--stage", previewStage);
    expect(destroyPreview.code, destroyPreview.stderr).toBe(0);

    const branchesRes = await fetch(`${apiUrl}/v1/databases/notes/branches`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const branches = (await branchesRes.json()) as { meta: { name: string } }[];
    expect(branches.map((b) => b.meta.name)).toEqual(["main"]);

    const prodStillAlive = await fetch(`http://127.0.0.1:${httpPort}/notes`, {
      headers: { Host: prodHost },
    });
    expect(prodStillAlive.status).toBe(200);
    expect(((await prodStillAlive.json()) as { notes: string[][] }).notes).toEqual([
      ["42", "tested via alchemy", created.digest],
    ]);

    // 6. Verify auto-derived Alakir Capability Graph for prod.
    const graphRes = await fetch(`${apiUrl}/v1/graph`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const graph = (await graphRes.json()) as {
      edges: { from: string; to: string; capability: string }[];
    };
    const prodSvc = "service:notes-app-prod-api";
    expect(
      graph.edges.some(
        (e) => e.from === prodSvc && e.to === "db:notes" && e.capability === "database",
      ),
    ).toBe(true);
    expect(
      graph.edges.some(
        (e) =>
          e.from === prodSvc &&
          e.to === "secret:notes-app-prod-api-banner" &&
          e.capability === "secret",
      ),
    ).toBe(true);
    expect(
      graph.edges.some(
        (e) => e.from === prodSvc && e.to === "cas:cluster" && e.capability === "cas:write",
      ),
    ).toBe(true);
    expect(
      graph.edges.some(
        (e) =>
          e.from === prodSvc &&
          e.to === "do:notes-app-prod-notes-objects/NoteCounter" &&
          e.capability === "do:call",
      ),
    ).toBe(true);
    expect(
      graph.edges.some(
        (e) =>
          e.from === prodSvc &&
          e.to === "do:notes-app-prod-todo-domain/Object" &&
          e.capability === "do:call",
      ),
    ).toBe(true);

    // 7. Idempotent plan reports no changes.
    const plan = await runAlchemy("plan", "--stage", prodStage);
    expect(plan.code, plan.stderr).toBe(0);
    expect(plan.stdout).toMatch(/5 no change|Plan: no changes/);

    // 8. Destroy prod cleans up all remaining resources.
    const destroyProd = await runAlchemy("destroy", "--yes", "--stage", prodStage);
    expect(destroyProd.code, destroyProd.stderr).toBe(0);

    const svcCheck = await fetch(`${apiUrl}/v1/services/notes-app-prod-api`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(svcCheck.status).toBe(404);
    const workerCheck = await fetch(`${apiUrl}/v1/workers/notes-app-prod-notes-objects`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(workerCheck.status).toBe(404);
    const domainWorkerCheck = await fetch(`${apiUrl}/v1/workers/notes-app-prod-todo-domain`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(domainWorkerCheck.status).toBe(404);
    const dbCheck = await fetch(`${apiUrl}/v1/databases/notes`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(dbCheck.status).toBe(404);
    const secCheck = await fetch(`${apiUrl}/v1/secrets/notes-app-prod-api-banner`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(secCheck.status).toBe(404);

    // Keep unused import check satisfied.
    expect(typeof Alakir.providers).toBe("function");
  }, 60_000);
});
