import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import type { DoShardStatus, MetricsResponse, StateResponse } from '../api/generated';
import { allDoObjects } from './apps';

const MAX_POINTS = 40;

export interface MetricsHistory {
  hostLoad: number[];
  hostMemPct: number[];
  wfCount: number[];
  doCount: number[];
  dbBranches: number[];
  svcMem: Record<string, number[]>;
  svcCpu: Record<string, number[]>;
  allocCpuPct: Record<string, number>;
}

const EMPTY_HISTORY: MetricsHistory = {
  hostLoad: [],
  hostMemPct: [],
  wfCount: [],
  doCount: [],
  dbBranches: [],
  svcMem: {},
  svcCpu: {},
  allocCpuPct: {},
};

export interface CpuSample {
  ns: number;
  ts: number;
}

export function pushRing(arr: readonly number[], value: number, max = MAX_POINTS): number[] {
  const safe = Number.isFinite(value) ? value : 0;
  const next = arr.length >= max ? arr.slice(arr.length - max + 1) : [...arr];
  next.push(safe);
  return next;
}

export function advanceMetricsHistory(
  prev: MetricsHistory,
  prevCpu: Record<string, CpuSample>,
  state: StateResponse | undefined,
  metrics: MetricsResponse | undefined,
  shards: DoShardStatus[] | undefined,
): { history: MetricsHistory; nextCpu: Record<string, CpuSample> } {
  const nextCpu: Record<string, CpuSample> = { ...prevCpu };
  const allocCpuPct: Record<string, number> = { ...prev.allocCpuPct };

  let hostLoad = prev.hostLoad;
  let hostMemPct = prev.hostMemPct;
  const svcMem = { ...prev.svcMem };
  const svcCpu = { ...prev.svcCpu };

  if (metrics) {
    const ts = metrics.timestamp_ms || Date.now();
    const h = metrics.host;
    const memPct = h.mem_total_bytes ? (h.mem_used_bytes / h.mem_total_bytes) * 100 : 0;
    hostMemPct = pushRing(hostMemPct, memPct);
    hostLoad = pushRing(hostLoad, h.load_avg[0] ?? 0);

    for (const [id, m] of Object.entries(metrics.allocs ?? {})) {
      const prior = prevCpu[id];
      if (prior && ts > prior.ts && m.cpu_usage_ns >= prior.ns) {
        allocCpuPct[id] = ((m.cpu_usage_ns - prior.ns) / ((ts - prior.ts) * 1e6)) * 100;
      } else if (allocCpuPct[id] === undefined) {
        allocCpuPct[id] = 0;
      }
      nextCpu[id] = { ns: m.cpu_usage_ns, ts };
    }

    if (state) {
      const aggMem: Record<string, number> = {};
      const aggCpu: Record<string, number> = {};
      for (const a of Object.values(state.state.allocs ?? {})) {
        const m = metrics.allocs?.[a.id];
        if (!m) continue;
        aggMem[a.service] = (aggMem[a.service] ?? 0) + m.memory_bytes;
        aggCpu[a.service] = (aggCpu[a.service] ?? 0) + (allocCpuPct[String(a.id)] ?? 0);
      }
      for (const name of Object.keys(state.state.services ?? {})) {
        svcMem[name] = pushRing(svcMem[name] ?? [], aggMem[name] ?? 0);
        svcCpu[name] = pushRing(svcCpu[name] ?? [], aggCpu[name] ?? 0);
      }
    }
  }

  let wfCount = prev.wfCount;
  let doCount = prev.doCount;
  let dbBranches = prev.dbBranches;

  if (shards) {
    const dos = allDoObjects(shards);
    wfCount = pushRing(wfCount, dos.filter((o) => o.worker === '_temporal' && o.cls === 'Workflow').length);
    doCount = pushRing(doCount, dos.length);
  }
  if (state) {
    const totalBr = Object.values(state.state.databases ?? {}).reduce(
      (acc, d) => acc + Object.keys(d.branches ?? {}).length,
      0,
    );
    dbBranches = pushRing(dbBranches, totalBr);
  }

  return {
    history: { hostLoad, hostMemPct, wfCount, doCount, dbBranches, svcMem, svcCpu, allocCpuPct },
    nextCpu,
  };
}

const MetricsHistoryContext = createContext<MetricsHistory>(EMPTY_HISTORY);

export function MetricsHistoryProvider({
  state,
  metrics,
  shards,
  children,
}: {
  state: StateResponse | undefined;
  metrics: MetricsResponse | undefined;
  shards: DoShardStatus[] | undefined;
  children: ReactNode;
}) {
  const [history, setHistory] = useState<MetricsHistory>(EMPTY_HISTORY);
  const prevCpuRef = useRef<Record<string, CpuSample>>({});
  const lastTsRef = useRef<string>('');

  useEffect(() => {
    const sig = `${metrics?.timestamp_ms ?? 0}:${state?.applied_index ?? 0}:${shards?.length ?? 0}`;
    if (sig === lastTsRef.current || (!state && !metrics && !shards)) return;
    lastTsRef.current = sig;
    setHistory((prev) => {
      const { history: next, nextCpu } = advanceMetricsHistory(
        prev,
        prevCpuRef.current,
        state,
        metrics,
        shards,
      );
      prevCpuRef.current = nextCpu;
      return next;
    });
  }, [state, metrics, shards]);

  return (
    <MetricsHistoryContext.Provider value={history}>
      {children}
    </MetricsHistoryContext.Provider>
  );
}

export function useMetricsHistory(): MetricsHistory {
  return useContext(MetricsHistoryContext);
}
