import { describe, expect, test } from 'bun:test';
import { analyzeCiDag, ciKindInfo, pickDefaultCiNode } from '../lib/ciDag';
import { buildMockCiFuzzRun, MOCK_FUZZ_FAIL_REPORT, MOCK_FUZZ_PASS_REPORT } from '../lib/fuzzMock';
import { appendLogRing, buildSpanTree } from '../pages/SysTelemetryPage';
import type { CiRunState, TelemetryLog, TelemetrySpan } from '../api/generated';

describe('system view pure algorithms', () => {
  test('analyzeCiDag computes stage columns and critical path', () => {
    const run = {
      repo: 'kinoko-sh/alakir',
      run_id: 'r1',
      flake_ref: 'github:kinoko-sh/alakir/main',
      status: 'Passed',
      created_at_ms: 1000,
      finished_at_ms: 8000,
      nodes: {
        deps: {
          id: 'deps',
          label: 'deps',
          kind: { PureNix: { drv_path: '/nix/store/a.drv', out_paths: [], system: 'x86_64-linux', is_shared_dep: true } },
          deps: [],
          status: 'Passed',
          started_at_ms: 1000,
          finished_at_ms: 4000,
        },
        fast: {
          id: 'fast',
          label: 'fmt',
          kind: { PureNix: { drv_path: '/nix/store/b.drv', out_paths: [], system: 'x86_64-linux', is_shared_dep: false } },
          deps: ['deps'],
          status: 'Cached',
          started_at_ms: 4000,
          finished_at_ms: 4100,
        },
        slow: {
          id: 'slow',
          label: 'build',
          kind: { PureNix: { drv_path: '/nix/store/c.drv', out_paths: [], system: 'x86_64-linux', is_shared_dep: false } },
          deps: ['deps'],
          status: 'Failed',
          started_at_ms: 4000,
          finished_at_ms: 8000,
        },
      },
    } as unknown as CiRunState;

    const dag = analyzeCiDag(run, 8000);
    expect(dag.col.get('deps')).toBe(0);
    expect(dag.col.get('slow')).toBe(1);
    expect(dag.critMs).toBe(7000);
    expect([...dag.critNodes]).toEqual(['slow', 'deps']);
    expect(dag.critEdges.has('deps->slow')).toBe(true);
    expect(pickDefaultCiNode(run)).toBe('slow');
  });

  test('analyzeCiDag places Fuzz nodes in dedicated FUZZ STAGE between builds and CD effects', () => {
    const run = buildMockCiFuzzRun('fail');
    const dag = analyzeCiDag(run);
    expect(dag.counts.fuzz).toBe(1);
    expect(dag.counts.effects).toBe(1);
    const buildCol = dag.col.get('drv:actors-wasm')!;
    const fuzzCol = dag.col.get('fuzz:bank-ledger')!;
    const effCol = dag.col.get('effect:deploy-prod')!;
    expect(fuzzCol).toBe(buildCol + 1);
    expect(effCol).toBe(fuzzCol + 1);
    expect(dag.stageTitle(fuzzCol)).toBe('FUZZ STAGE');
    expect(ciKindInfo(run.nodes['fuzz:bank-ledger']!).type).toBe('fuzz');
    expect(MOCK_FUZZ_FAIL_REPORT.counterexample?.minimized_steps.length).toBeGreaterThan(0);
    expect(MOCK_FUZZ_PASS_REPORT.status).toBe('Passed');
  });

  test('buildSpanTree nests children under parents sorted by start_ns', () => {
    const spans: TelemetrySpan[] = [
      {
        trace_id: 't1',
        span_id: 'child2',
        parent_span_id: 'root',
        service: 'db',
        node_id: 1,
        kind: 'db',
        name: 'SELECT',
        start_ns: 200,
        end_ns: 250,
        status: 'ok',
      },
      {
        trace_id: 't1',
        span_id: 'root',
        service: 'ingress',
        node_id: 1,
        kind: 'http',
        name: 'GET /',
        start_ns: 100,
        end_ns: 300,
        status: 'ok',
      },
      {
        trace_id: 't1',
        span_id: 'child1',
        parent_span_id: 'root',
        service: 'worker',
        node_id: 1,
        kind: 'worker',
        name: 'handle',
        start_ns: 120,
        end_ns: 180,
        status: 'ok',
      },
    ];

    const tree = buildSpanTree(spans);
    expect(tree.map((r) => [r.span.span_id, r.depth])).toEqual([
      ['root', 0],
      ['child1', 1],
      ['child2', 1],
    ]);
  });

  test('appendLogRing prepends and enforces max cap', () => {
    const mk = (ts_ns: number): TelemetryLog => ({
      ts_ns,
      level: 'info',
      service: 'api',
      node_id: 1,
      source: 'daemon',
      body: `msg-${ts_ns}`,
    });
    let logs: TelemetryLog[] = [];
    for (let i = 1; i <= 5; i++) logs = appendLogRing(logs, mk(i), 3);
    expect(logs.map((l) => l.ts_ns)).toEqual([5, 4, 3]);
  });
});
