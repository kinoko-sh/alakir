import type {
  CiDagNode,
  CiNodeStatus,
  CiRepoState,
  CiRunState,
  CiRunSummary,
} from '../api/generated';

function ciRunNumericId(runId: string): number {
  const m = runId.match(/(\d+)$/);
  return m ? Number(m[1]) : 0;
}

export function sortCiRunsDesc(runs: readonly CiRunSummary[]): CiRunSummary[] {
  return [...runs].sort(
    (a, b) =>
      (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0) ||
      ciRunNumericId(b.run_id) - ciRunNumericId(a.run_id) ||
      b.run_id.localeCompare(a.run_id),
  );
}

export function sortCiReposDesc(repos: readonly CiRepoState[]): CiRepoState[] {
  const latestMs = (r: CiRepoState) =>
    (r.recent_runs ?? []).reduce((m, run) => Math.max(m, run.created_at_ms ?? 0), 0);
  return [...repos].sort((a, b) => latestMs(b) - latestMs(a) || a.repo.localeCompare(b.repo));
}

export const CI_STATUS_RANK: Record<string, number> = {
  Failed: 0,
  Running: 1,
  Queued: 2,
  Passed: 3,
  Skipped: 4,
  Cancelled: 5,
  Cached: 6,
};

export interface CiNodeTiming {
  startOff: number | null;
  durMs: number | null;
}

export interface CiDagAnalysis {
  nodes: CiDagNode[];
  byId: Map<string, CiDagNode>;
  rdeps: Map<string, string[]>;
  col: Map<string, number>;
  timing: Map<string, CiNodeTiming>;
  wallMs: number;
  baseMs: number;
  critNodes: Set<string>;
  critEdges: Set<string>;
  critMs: number;
  counts: Record<string, number>;
  stageTitle: (colIdx: number) => string;
  ancestors: (id: string) => Set<string>;
  descendants: (id: string) => Set<string>;
}

export function ciKindInfo(n: CiDagNode): {
  type: 'effect' | 'fuzz' | 'shared' | 'nix';
  label: string;
  short: string;
  sys: string;
} {
  if ('Fuzz' in n.kind && n.kind.Fuzz) {
    return {
      type: 'fuzz',
      label: 'FUZZ MODEL',
      short: 'FUZZ',
      sys: n.kind.Fuzz.system ?? '',
    };
  }
  if ('ImpureEffect' in n.kind && n.kind.ImpureEffect) {
    return {
      type: 'effect',
      label: 'CD EFFECT',
      short: 'EFFECT',
      sys: n.kind.ImpureEffect.system ?? '',
    };
  }
  const pure = 'PureNix' in n.kind ? n.kind.PureNix : undefined;
  const sys = pure?.system ?? '';
  if (pure?.is_shared_dep) {
    return { type: 'shared', label: 'SHARED DRV', short: 'SHARED', sys };
  }
  return { type: 'nix', label: 'NIX', short: sys.startsWith('aarch64') ? 'ARM64' : 'NIX', sys };
}

export function ciStatusTone(st: CiNodeStatus | string): 'ok' | 'cache' | 'run' | 'bad' | 'warn' | 'mut' {
  switch (st) {
    case 'Passed':
      return 'ok';
    case 'Cached':
      return 'cache';
    case 'Running':
    case 'Evaluating':
      return 'run';
    case 'Failed':
      return 'bad';
    case 'Queued':
      return 'warn';
    default:
      return 'mut';
  }
}

export function analyzeCiDag(run: CiRunState, nowMs = Date.now()): CiDagAnalysis {
  const rawNodes = Object.values(run.nodes ?? {});
  const byId = new Map(rawNodes.map((n) => [n.id, n]));
  const rdeps = new Map<string, string[]>(rawNodes.map((n) => [n.id, []]));
  for (const n of rawNodes) {
    for (const d of n.deps ?? []) {
      rdeps.get(d)?.push(n.id);
    }
  }

  const endNow = run.finished_at_ms ?? nowMs;
  const baseMs = run.created_at_ms || endNow;
  let maxEndMs = baseMs;
  const timing = new Map<string, CiNodeTiming>();
  for (const n of rawNodes) {
    const startOff = n.started_at_ms != null ? Math.max(0, n.started_at_ms - baseMs) : null;
    const endMs = n.finished_at_ms ?? (n.status === 'Running' ? endNow : n.started_at_ms);
    const durMs =
      n.started_at_ms != null && endMs != null ? Math.max(0, endMs - n.started_at_ms) : null;
    if (endMs && endMs > maxEndMs) maxEndMs = endMs;
    timing.set(n.id, { startOff, durMs });
  }
  const wallMs = Math.max(1000, maxEndMs - baseMs, endNow - baseMs);

  const isShared = (n: CiDagNode | undefined) =>
    !!n && 'PureNix' in n.kind && !!n.kind.PureNix?.is_shared_dep;
  const isFuzz = (n: CiDagNode | undefined) => !!n && 'Fuzz' in n.kind;
  const isEffect = (n: CiDagNode | undefined) => !!n && 'ImpureEffect' in n.kind;

  const sharedMemo = new Map<string, number>();
  const sharedDepth = (id: string, seen = new Set<string>()): number => {
    if (sharedMemo.has(id)) return sharedMemo.get(id)!;
    if (seen.has(id)) return 0;
    seen.add(id);
    let d = 0;
    for (const p of byId.get(id)?.deps ?? []) {
      if (isShared(byId.get(p))) d = Math.max(d, sharedDepth(p, seen) + 1);
    }
    sharedMemo.set(id, d);
    return d;
  };

  const pureMemo = new Map<string, number>();
  const pureDepth = (id: string, seen = new Set<string>()): number => {
    if (pureMemo.has(id)) return pureMemo.get(id)!;
    if (seen.has(id)) return 0;
    seen.add(id);
    let d = 0;
    for (const p of byId.get(id)?.deps ?? []) {
      const pn = byId.get(p);
      if (pn && !isShared(pn) && !isFuzz(pn) && !isEffect(pn)) d = Math.max(d, pureDepth(p, seen) + 1);
    }
    pureMemo.set(id, d);
    return d;
  };

  let maxShared = -1;
  let hasFuzz = false;
  for (const n of rawNodes) {
    if (isShared(n)) maxShared = Math.max(maxShared, sharedDepth(n.id));
    if (isFuzz(n)) hasFuzz = true;
  }
  const pureBase = maxShared + 1;
  let maxPure = pureBase;
  const col = new Map<string, number>();
  for (const n of rawNodes) {
    if (isShared(n)) {
      col.set(n.id, sharedDepth(n.id));
    } else if (!isFuzz(n) && !isEffect(n)) {
      const c = pureBase + pureDepth(n.id);
      col.set(n.id, c);
      maxPure = Math.max(maxPure, c);
    }
  }
  const fuzzCol = hasFuzz ? maxPure + 1 : -1;
  const effectCol = hasFuzz ? fuzzCol + 1 : maxPure + 1;
  for (const n of rawNodes) {
    if (isFuzz(n)) col.set(n.id, fuzzCol);
    if (isEffect(n)) col.set(n.id, effectCol);
  }

  const walk = (start: string[], nextFn: (id: string) => string[]) => {
    const out = new Set<string>();
    const queue = [...start];
    while (queue.length) {
      const cur = queue.shift()!;
      if (!byId.has(cur) || out.has(cur)) continue;
      out.add(cur);
      for (const nxt of nextFn(cur)) queue.push(nxt);
    }
    return out;
  };
  const ancCache = new Map<string, Set<string>>();
  const descCache = new Map<string, Set<string>>();
  const ancestors = (id: string) => {
    let s = ancCache.get(id);
    if (!s) {
      s = walk(byId.get(id)?.deps ?? [], (x) => byId.get(x)?.deps ?? []);
      ancCache.set(id, s);
    }
    return s;
  };
  const descendants = (id: string) => {
    let s = descCache.get(id);
    if (!s) {
      s = walk(rdeps.get(id) ?? [], (x) => rdeps.get(x) ?? []);
      descCache.set(id, s);
    }
    return s;
  };

  const order = [...rawNodes].sort(
    (a, b) => (col.get(a.id) ?? 0) - (col.get(b.id) ?? 0) || a.id.localeCompare(b.id),
  );
  const dp = new Map<string, number>();
  const prev = new Map<string, string>();
  for (const n of order) {
    const w = timing.get(n.id)?.durMs ?? 0;
    let bestP: string | null = null;
    let bestV = 0;
    for (const d of n.deps ?? []) {
      const v = dp.get(d) ?? 0;
      if (v > bestV) {
        bestV = v;
        bestP = d;
      }
    }
    dp.set(n.id, bestV + w);
    if (bestP) prev.set(n.id, bestP);
  }
  let endId: string | null = null;
  let critMs = 0;
  for (const [id, v] of dp.entries()) {
    if (v > critMs) {
      critMs = v;
      endId = id;
    }
  }
  const critNodes = new Set<string>();
  const critEdges = new Set<string>();
  for (let cur = endId; cur; cur = prev.get(cur) ?? null) {
    critNodes.add(cur);
    const p = prev.get(cur);
    if (p) critEdges.add(`${p}->${cur}`);
  }

  const counts: Record<string, number> = {
    total: rawNodes.length,
    Cached: 0,
    Passed: 0,
    Running: 0,
    Failed: 0,
    Queued: 0,
    Skipped: 0,
    Cancelled: 0,
    fuzz: 0,
    effects: 0,
  };
  for (const n of rawNodes) {
    counts[n.status] = (counts[n.status] ?? 0) + 1;
    if (isFuzz(n)) counts.fuzz++;
    if (isEffect(n)) counts.effects++;
  }

  const stageTitle = (c: number) => {
    if (c <= maxShared) return maxShared > 0 && c === 0 ? 'BASE DEPS' : 'SHARED DEPS';
    if (c === fuzzCol) return 'FUZZ STAGE';
    if (c === effectCol) return 'CD EFFECTS';
    return c === pureBase ? 'BUILD & CHECKS' : `STAGE ${c - pureBase + 1}`;
  };

  return {
    nodes: rawNodes,
    byId,
    rdeps,
    col,
    timing,
    wallMs,
    baseMs,
    critNodes,
    critEdges,
    critMs,
    counts,
    stageTitle,
    ancestors,
    descendants,
  };
}

export function pickDefaultCiNode(run: CiRunState): string | null {
  const nodes = Object.values(run.nodes ?? {});
  if (!nodes.length) return run.eval_log_digest ? 'eval' : null;
  const sorted = [...nodes].sort(
    (a, b) =>
      (CI_STATUS_RANK[a.status] ?? 9) - (CI_STATUS_RANK[b.status] ?? 9) ||
      a.label.localeCompare(b.label),
  );
  return sorted[0]?.id ?? null;
}
