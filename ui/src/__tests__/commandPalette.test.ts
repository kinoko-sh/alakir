import { describe, expect, test } from 'bun:test';
import { buildApps } from '../lib/apps';
import { sortCiReposDesc, sortCiRunsDesc } from '../lib/ciDag';
import { buildPaletteIndex, filterPaletteItems } from '../lib/commandPalette';
import type { CiRepoState, ClusterState } from '../api/generated';

function sampleState(): ClusterState {
  return {
    next_alloc_id: 1,
    next_wg_host: 2,
    nodes: {
      1: {
        id: 1,
        role: 'Voter',
        wg_pubkey: 'pk',
        wg_ip: '10.100.0.1',
        control_addr: '10.0.0.1:7400',
        labels: { region: 'fi-hel2' },
        capacity: { memory_mb: 8192, cpu_millicores: 4000 },
        status: 'Ready',
      },
    },
    services: {
      morphology: {
        name: 'morphology',
        generation: 3,
        history: [],
        failed_attempts: 0,
        spec: {
          name: 'morphology',
          store_path: '/nix/store/aaa',
          exec: ['bin/m'],
          replicas: 1,
          resources: { memory_mb: 128, cpu_millicores: 250 },
          databases: ['morphdb'],
        },
      },
    },
    allocs: {},
    databases: {
      morphdb: {
        spec: { name: 'morphdb' },
        members: [1],
        url_secret: 'db/morphdb/url',
        password_secret: 'db/morphdb/password',
        branches: {
          main: { name: 'main', created_at_ms: 100 },
          preview: { name: 'preview', created_at_ms: 200 },
        },
        created_at_ms: 100,
      },
    },
    workers: {},
    secrets: {},
    certs: {},
    streams: {
      orders: { name: 'orders', partitions: 4 },
    },
  } as unknown as ClusterState;
}

const sampleRepos: CiRepoState[] = [
  {
    repo: 'kinoko-sh/old',
    next_run_seq: 2,
    recent_runs: [
      {
        run_id: 'run-1',
        flake_ref: 'github:kinoko-sh/old',
        git_rev: 'aaaa1111',
        git_ref: 'refs/heads/main',
        status: 'Passed',
        total_nodes: 2,
        passed_nodes: 2,
        cached_nodes: 0,
        failed_nodes: 0,
        created_at_ms: 1000,
        finished_at_ms: 1500,
      },
    ],
  },
  {
    repo: 'kinoko-sh/alakir',
    next_run_seq: 13,
    recent_runs: [
      {
        run_id: 'run-10',
        flake_ref: 'github:kinoko-sh/alakir',
        git_rev: 'bbbb2222',
        git_ref: 'refs/heads/main',
        status: 'Passed',
        total_nodes: 4,
        passed_nodes: 4,
        cached_nodes: 0,
        failed_nodes: 0,
        created_at_ms: 2000,
        finished_at_ms: 2500,
      },
      {
        run_id: 'run-12',
        flake_ref: 'github:kinoko-sh/alakir',
        git_rev: 'dddd4444',
        git_ref: 'refs/heads/main',
        status: 'Running',
        total_nodes: 4,
        passed_nodes: 2,
        cached_nodes: 0,
        failed_nodes: 0,
        created_at_ms: 5000,
        finished_at_ms: null,
      },
      {
        run_id: 'run-11',
        flake_ref: 'github:kinoko-sh/alakir',
        git_rev: 'cccc3333',
        git_ref: 'refs/heads/main',
        status: 'Failed',
        total_nodes: 4,
        passed_nodes: 3,
        cached_nodes: 0,
        failed_nodes: 1,
        created_at_ms: 3000,
        finished_at_ms: 3400,
      },
    ],
  },
];

describe('reverse-chronological CI sorting', () => {
  test('sortCiRunsDesc puts newest runs first regardless of input order', () => {
    const sorted = sortCiRunsDesc(sampleRepos[1].recent_runs);
    expect(sorted.map((r) => r.run_id)).toEqual(['run-12', 'run-11', 'run-10']);
  });

  test('sortCiReposDesc puts most recently active repository first', () => {
    const sorted = sortCiReposDesc(sampleRepos);
    expect(sorted.map((r) => r.repo)).toEqual(['kinoko-sh/alakir', 'kinoko-sh/old']);
  });
});

describe('universal command palette', () => {
  test('indexes apps, sub-area scopes, databases, CI runs (newest first), streams, and nodes', () => {
    const state = sampleState();
    const apps = buildApps(state, [], { showInternal: true });
    const index = buildPaletteIndex({
      apps,
      activeAppId: 'morphology',
      state,
      shards: [],
      ciRepos: sampleRepos,
    });

    // Active app sub-areas are pinned at top when query is empty
    const empty = filterPaletteItems(index.rootItems, '');
    expect(empty[0].section).toBe('Current App · morphology');
    expect(empty.some((i) => i.id === 'app:morphology' && i.scopeId === 'app:morphology')).toBe(true);

    // App sub-area scope exposes all tabs + DB SQL console
    const appScope = index.scopes['app:morphology'];
    expect(appScope).toBeDefined();
    expect(appScope.items.map((i) => i.title)).toContain('Durable Objects');
    expect(appScope.items.map((i) => i.title)).toContain('morphdb · SQL Console');

    // CI scope lists runs newest-first
    const ciRuns = index.scopes['sys:ci'].items.filter((i) => i.section === 'Recent CI Runs');
    expect(ciRuns.slice(0, 3).map((i) => i.title)).toEqual([
      'kinoko-sh/alakir · run-12',
      'kinoko-sh/alakir · run-11',
      'kinoko-sh/alakir · run-10',
    ]);
  });

  test('multi-token search jumps straight to sub-areas, SQL console, CI runs, and streams', () => {
    const state = sampleState();
    const apps = buildApps(state, [], { showInternal: true });
    const index = buildPaletteIndex({
      apps,
      activeAppId: null,
      state,
      shards: [],
      ciRepos: sampleRepos,
    });

    const dos = filterPaletteItems(index.rootItems, 'morph dos');
    expect(dos[0].target).toEqual({ to: '/apps/$appId/dos', params: { appId: 'morphology' } });

    const sql = filterPaletteItems(index.rootItems, 'morphdb sql');
    expect(sql[0].target).toEqual({
      to: '/apps/$appId/databases/$dbName',
      params: { appId: 'morphology', dbName: 'morphdb' },
      search: { tab: 'sql', branch: 'main' },
    });

    const run = filterPaletteItems(index.rootItems, 'run-12');
    expect(run[0].target).toEqual({
      to: '/system/ci/$owner/$repo/runs/$runId',
      params: { owner: 'kinoko-sh', repo: 'alakir', runId: 'run-12' },
    });

    const stream = filterPaletteItems(index.rootItems, 'orders');
    expect(stream[0].target).toEqual({
      to: '/system/streams/$streamName',
      params: { streamName: 'orders' },
    });

    const raft = filterPaletteItems(index.rootItems, 'raft');
    expect(raft[0].target).toEqual({ to: '/system/cluster', search: { tab: 'raft' } });

    const sb = filterPaletteItems(index.rootItems, 'morph sandbox');
    expect(sb[0].target).toEqual({
      to: '/apps/$appId/sandboxes',
      params: { appId: 'morphology' },
    });

    const sbExecs = filterPaletteItems(index.rootItems, 'sandbox execs');
    expect(sbExecs[0].target).toEqual({
      to: '/system/sandboxes',
      search: { tab: 'execs' },
    });
  });
});
