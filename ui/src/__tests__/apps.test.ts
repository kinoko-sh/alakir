import { describe, expect, test } from 'bun:test';
import {
  buildAppGroups,
  buildApps,
  envAppId,
  findApp,
  parseDoKey,
  shortComponentLabel,
  standaloneAppId,
} from '../lib/apps';
import type { ClusterState, DoShardStatus } from '../api/generated';

function emptyState(): ClusterState {
  return {
    next_alloc_id: 1,
    next_wg_host: 2,
    nodes: {},
    services: {},
    allocs: {},
    databases: {},
    workers: {},
    secrets: {},
    certs: {},
  };
}

describe('apps derivation', () => {
  test('parseDoKey splits worker/class/id with slashes in id', () => {
    expect(parseDoKey('_temporal/Workflow/billing/order-42')).toEqual({
      worker: '_temporal',
      cls: 'Workflow',
      id: 'billing/order-42',
    });
  });

  test('groups services and workers by app/environment and ranks prod before staging', () => {
    const state = emptyState();
    state.services = {
      'shop-staging-api': {
        name: 'shop-staging-api',
        generation: 2,
        history: [],
        failed_attempts: 0,
        spec: {
          name: 'shop-staging-api',
          store_path: '/nix/store/aaa',
          exec: ['bin/api'],
          replicas: 1,
          resources: { memory_mb: 128, cpu_millicores: 250 },
          app: 'shop',
          environment: 'staging',
        },
      },
      'shop-prod-api': {
        name: 'shop-prod-api',
        generation: 4,
        history: [],
        failed_attempts: 0,
        spec: {
          name: 'shop-prod-api',
          store_path: '/nix/store/bbb',
          exec: ['bin/api'],
          replicas: 2,
          resources: { memory_mb: 256, cpu_millicores: 500 },
          app: 'shop',
          environment: 'prod',
          databases: ['shop'],
        },
      },
    };
    state.databases = {
      shop: {
        spec: { name: 'shop' },
        members: [1],
        url_secret: 'db/shop/url',
        password_secret: 'db/shop/password',
        branches: {
          main: { name: 'main', created_at_ms: 1 },
        },
        created_at_ms: 1,
      },
    };

    const shards: DoShardStatus[] = [
      {
        shard_id: 0,
        leader: 1,
        is_leader: true,
        term: 1,
        next_fence_token: 1,
        active_objects: 1,
        cached_timelines: 1,
        cached_layers: 0,
        max_cached_layers: 10,
        buffered_wal: 0,
        objects: [
          {
            key: '_temporal/Workflow/shop/wf-1',
            owner: 1,
            fence_token: 1,
            lease_expires_at_ms: 9999,
            committed_lsn: 3,
            flushed_to_s3_lsn: 3,
            inbox_len: 0,
            outbox_len: 0,
            alarms_len: 0,
          },
        ],
      },
    ];

    const apps = buildApps(state, shards, { showInternal: false });
    expect(apps.map((a) => a.id)).toEqual([envAppId('shop', 'prod'), envAppId('shop', 'staging')]);

    const groups = buildAppGroups(apps);
    expect(groups).toHaveLength(1);
    expect(groups[0].grouped).toBe(true);
    expect(groups[0].envs.map((e) => e.envName)).toEqual(['prod', 'staging']);
    expect(groups[0].envs[0].workflows).toHaveLength(1);
    expect(groups[0].envs[0].dbs).toHaveLength(1);
    expect(shortComponentLabel('shop-prod-api', 'shop', 'prod')).toBe('api');
  });

  test('toggles internal system apps (_ci, _temporal)', () => {
    const state = emptyState();
    expect(buildApps(state, [], { showInternal: false })).toHaveLength(0);
    const withInternal = buildApps(state, [], { showInternal: true });
    expect(withInternal.map((a) => a.groupName)).toEqual(['_ci', '_temporal']);
  });

  test('produces clean URL slugs and preserves legacy appId lookup', () => {
    expect(standaloneAppId('morphology')).toBe('morphology');
    expect(envAppId('shop', 'prod')).toBe('shop@prod');

    const state = emptyState();
    state.services = {
      morphology: {
        name: 'morphology',
        generation: 1,
        history: [],
        failed_attempts: 0,
        spec: {
          name: 'morphology',
          store_path: '/nix/store/aaa',
          exec: ['bin/m'],
          replicas: 1,
          resources: { memory_mb: 128, cpu_millicores: 250 },
        },
      },
      'shop-prod': {
        name: 'shop-prod',
        generation: 1,
        history: [],
        failed_attempts: 0,
        spec: {
          name: 'shop-prod',
          store_path: '/nix/store/bbb',
          exec: ['bin/s'],
          replicas: 1,
          resources: { memory_mb: 128, cpu_millicores: 250 },
          app: 'shop',
          environment: 'prod',
        },
      },
    };
    const apps = buildApps(state, []);
    expect(findApp(apps, 'morphology')?.id).toBe('morphology');
    expect(findApp(apps, 'standalone:morphology')?.id).toBe('morphology');
    expect(findApp(apps, 'shop@prod')?.id).toBe('shop@prod');
    expect(findApp(apps, 'env:shop/prod')?.id).toBe('shop@prod');
  });

  test('does not conjure ghost apps from orphaned DOs of deleted workers', () => {
    const state = emptyState();
    state.workers = {
      'notes-app-prod-todo-domain': {
        name: 'notes-app-prod-todo-domain',
        generation: 1,
        history: [],
        created_at_ms: 1,
        spec: {
          name: 'notes-app-prod-todo-domain',
          runtime: 'js',
          wasm_digest: 'sha256:aaa',
          wasm_len: 10,
          app: 'notes-app',
          environment: 'prod',
        },
      },
    };
    const shards: DoShardStatus[] = [
      {
        shard_id: 0,
        leader: 1,
        is_leader: true,
        term: 1,
        next_fence_token: 1,
        active_objects: 0,
        cached_timelines: 3,
        cached_layers: 0,
        max_cached_layers: 10,
        buffered_wal: 0,
        objects: [
          {
            key: 'notes-app-prod-todo-domain/Todo/t-1',
            owner: null,
            fence_token: 1,
            lease_expires_at_ms: 0,
            committed_lsn: 2,
            flushed_to_s3_lsn: 2,
            inbox_len: 0,
            outbox_len: 0,
            alarms_len: 0,
          },
          {
            key: 'notes-app-feat-preview-todo-domain/Todo/t-ghost',
            owner: null,
            fence_token: 1,
            lease_expires_at_ms: 0,
            committed_lsn: 2,
            flushed_to_s3_lsn: 2,
            inbox_len: 0,
            outbox_len: 0,
            alarms_len: 0,
          },
          {
            key: '_ci/Index/default',
            owner: null,
            fence_token: 1,
            lease_expires_at_ms: 0,
            committed_lsn: 1,
            flushed_to_s3_lsn: 1,
            inbox_len: 0,
            outbox_len: 0,
            alarms_len: 0,
          },
        ],
      },
    ];

    const visible = buildApps(state, shards, { showInternal: false });
    expect(visible.map((a) => a.id)).toEqual([envAppId('notes-app', 'prod')]);
    expect(visible[0].dos.map((o) => o.id)).toEqual(['t-1']);

    const withInternal = buildApps(state, shards, { showInternal: true });
    expect(withInternal.map((a) => a.id)).toEqual([
      envAppId('notes-app', 'prod'),
      '_ci',
      '_temporal',
    ]);
    expect(withInternal.find((a) => a.id === '_ci')?.dos).toHaveLength(1);
  });
});
