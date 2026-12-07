import { describe, expect, test } from 'bun:test';
import { advanceMetricsHistory, pushRing } from '../lib/metricsHistory';
import { parseAndFilterServiceLogs } from '../pages/AppLogsPage';
import type { MetricsResponse, StateResponse } from '../api/generated';

describe('metrics history and log filtering', () => {
  test('pushRing caps length and coerces non-finite values', () => {
    let arr: number[] = [];
    for (let i = 0; i < 6; i++) arr = pushRing(arr, i, 4);
    expect(arr).toEqual([2, 3, 4, 5]);
    expect(pushRing([1], Number.NaN, 4)).toEqual([1, 0]);
  });

  test('advanceMetricsHistory computes CPU% delta and aggregates per service', () => {
    const state = {
      node_id: 1,
      is_leader: true,
      leader_id: 1,
      term: 1,
      applied_index: 1,
      routes: [],
      state: {
        next_alloc_id: 2,
        next_wg_host: 2,
        nodes: {},
        services: {
          api: {
            name: 'api',
            generation: 1,
            history: [],
            failed_attempts: 0,
            spec: {
              name: 'api',
              store_path: '/nix/store/x',
              exec: ['bin/api'],
              replicas: 1,
              resources: { memory_mb: 128, cpu_millicores: 250 },
            },
          },
        },
        allocs: {
          1: {
            id: 1,
            service: 'api',
            generation: 1,
            node_id: 1,
            port: 8080,
            spec: {
              name: 'api',
              store_path: '/nix/store/x',
              exec: ['bin/api'],
              replicas: 1,
              resources: { memory_mb: 128, cpu_millicores: 250 },
            },
            desired: 'Run',
            observed: 'Healthy',
          },
        },
        secrets: {},
        certs: {},
      },
    } as unknown as StateResponse;

    const m1: MetricsResponse = {
      node_id: 1,
      timestamp_ms: 1000,
      host: { mem_total_bytes: 1000, mem_used_bytes: 500, load_avg: [0.5, 0.4, 0.3], uptime_secs: 10, cpu_cores: 2 },
      allocs: { 1: { pid: 10, memory_bytes: 1024, memory_peak_bytes: 2048, cpu_usage_ns: 100_000_000, tasks: 1, restarts: 0, started_at_ms: 0 } },
    };
    const m2: MetricsResponse = {
      ...m1,
      timestamp_ms: 2000,
      allocs: { 1: { ...m1.allocs[1], cpu_usage_ns: 600_000_000 } },
    };

    const empty = {
      hostLoad: [],
      hostMemPct: [],
      wfCount: [],
      doCount: [],
      dbBranches: [],
      svcMem: {},
      svcCpu: {},
      allocCpuPct: {},
    };
    const step1 = advanceMetricsHistory(empty, {}, state, m1, []);
    expect(step1.history.hostMemPct).toEqual([50]);
    expect(step1.history.allocCpuPct['1']).toBe(0);

    const step2 = advanceMetricsHistory(step1.history, step1.nextCpu, state, m2, []);
    expect(step2.history.allocCpuPct['1']).toBeCloseTo(50, 5);
    expect(step2.history.svcCpu.api).toEqual([0, 50]);
    expect(step2.history.svcMem.api).toEqual([1024, 1024]);
  });

  test('parseAndFilterServiceLogs classifies levels and filters by search query', () => {
    const raw = {
      'alloc-1': 'INFO started\nWARN slow query\nlevel=error db connection lost',
    };
    const all = parseAndFilterServiceLogs(raw, 'ALL', '');
    expect(all.allCount).toBe(3);
    expect(all.matched.map((x) => x.lvl)).toEqual(['INFO', 'WARN', 'ERR']);

    const warnUp = parseAndFilterServiceLogs(raw, 'WARN', 'db');
    expect(warnUp.matched).toHaveLength(1);
    expect(warnUp.matched[0].lvl).toBe('ERR');
  });
});
