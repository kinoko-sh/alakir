import type { CiRepoState, ClusterState, DoShardStatus } from '../api/generated';
import type { AppEntry } from './apps';
import { sortCiReposDesc, sortCiRunsDesc } from './ciDag';

export interface GotoTarget {
  to: string;
  params?: Record<string, string>;
  search?: Record<string, unknown>;
}

export interface GotoItem {
  id: string;
  section: string;
  title: string;
  subtitle?: string;
  badge?: string;
  keywords: string;
  target: GotoTarget;
  /** When set, pressing Tab/Right drills into this sub-area scope. */
  scopeId?: string;
  scopeLabel?: string;
  /** Hidden when query is empty at root, but searchable when typing. */
  searchOnly?: boolean;
}

export interface PaletteScope {
  id: string;
  label: string;
  items: GotoItem[];
}

export interface PaletteIndex {
  rootItems: GotoItem[];
  scopes: Record<string, PaletteScope>;
}

function splitRepo(repo: string): [string, string] {
  const i = repo.indexOf('/');
  return i >= 0 ? [repo.slice(0, i), repo.slice(i + 1)] : ['default', repo];
}

function buildAppSubItems(app: AppEntry, section: string, prefixTitle: boolean): GotoItem[] {
  const pre = prefixTitle ? `${app.name} / ` : '';
  const appKw = [
    app.name,
    app.groupName,
    app.envName ?? '',
    ...app.services.map((s) => s.name),
    ...app.workers.map((w) => w.name),
    ...app.dbs.map((d) => d.spec.name),
  ]
    .filter(Boolean)
    .join(' ');
  const brCnt = app.dbs.reduce((acc, d) => acc + Object.keys(d.branches ?? {}).length, 0);
  const items: GotoItem[] = [
    {
      id: `app-sub:${app.id}:overview`,
      section,
      title: `${pre}Overview`,
      subtitle: app.nativeDesc ?? `${app.services.length} svc · ${app.workers.length} worker · ${app.dbs.length} db`,
      badge: 'overview',
      keywords: `${appKw} overview home topology summary`,
      target: { to: '/apps/$appId', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:deploys`,
      section,
      title: `${pre}Deployments`,
      subtitle: app.service
        ? `gen ${app.service.generation} · ${app.healthyAllocs}/${app.targetReplicas} healthy`
        : app.worker
          ? `worker gen ${app.worker.generation}`
          : 'releases & rollbacks',
      badge: 'deploys',
      keywords: `${appKw} deploys deployments releases rollback generation`,
      target: { to: '/apps/$appId/deploys', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:logs`,
      section,
      title: `${pre}Logs`,
      subtitle: 'service stdout & stderr (newest first)',
      badge: 'logs',
      keywords: `${appKw} logs stdout stderr tail`,
      target: { to: '/apps/$appId/logs', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:workflows`,
      section,
      title: `${pre}Workflows`,
      subtitle: `${app.workflows.length} workflows · ${app.schedules.length} schedules`,
      badge: 'temporal',
      keywords: `${appKw} workflows temporal schedules taskqueues`,
      target: { to: '/apps/$appId/workflows', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:databases`,
      section,
      title: `${pre}Databases`,
      subtitle: `${app.dbs.length} db · ${brCnt} branches`,
      badge: 'postgres',
      keywords: `${appKw} databases db postgres pg neon branches`,
      target: { to: '/apps/$appId/databases', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:dos`,
      section,
      title: `${pre}Durable Objects`,
      subtitle: `${app.dos.length} objects`,
      badge: 'dos',
      keywords: `${appKw} dos durable objects actors state cbor`,
      target: { to: '/apps/$appId/dos', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:sandboxes`,
      section,
      title: `${pre}Sandboxes`,
      subtitle: 'ephemeral sessions, execs & capabilities',
      badge: 'sandbox',
      keywords: `${appKw} sandboxes sandbox ephemeral exec preview overlayfs`,
      target: { to: '/apps/$appId/sandboxes', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
    {
      id: `app-sub:${app.id}:secrets`,
      section,
      title: `${pre}Secrets & Env`,
      subtitle: 'encrypted credentials & env vars',
      badge: 'secrets',
      keywords: `${appKw} secrets env credentials vars`,
      target: { to: '/apps/$appId/secrets', params: { appId: app.id } },
      searchOnly: prefixTitle,
    },
  ];

  for (const db of app.dbs) {
    const dbName = db.spec.name;
    const branches = Object.values(db.branches ?? {}).sort((a, b) => {
      if (a.name === 'main' && b.name !== 'main') return -1;
      if (b.name === 'main' && a.name !== 'main') return 1;
      return (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0);
    });
    items.push({
      id: `app-db:${app.id}:${dbName}:sql`,
      section: prefixTitle ? 'Databases' : `${app.name} · Databases`,
      title: `${pre}${dbName} · SQL Console`,
      subtitle: `${branches.length} branches · interactive query`,
      badge: 'sql',
      keywords: `${appKw} ${dbName} sql query console postgres branch`,
      target: {
        to: '/apps/$appId/databases/$dbName',
        params: { appId: app.id, dbName },
        search: { tab: 'sql', branch: 'main' },
      },
      searchOnly: prefixTitle,
    });
    for (const br of branches) {
      if (br.name === 'main') continue;
      items.push({
        id: `app-db:${app.id}:${dbName}:${br.name}`,
        section: prefixTitle ? 'Databases' : `${app.name} · Databases`,
        title: `${pre}${dbName} / ${br.name}`,
        subtitle: `branch · ${br.compute_state ?? 'Hibernated'}`,
        badge: 'branch',
        keywords: `${appKw} ${dbName} ${br.name} branch db postgres`,
        target: {
          to: '/apps/$appId/databases/$dbName',
          params: { appId: app.id, dbName },
          search: { tab: 'branches', branch: br.name },
        },
        searchOnly: true,
      });
    }
  }

  return items;
}

export function buildPaletteIndex({
  apps,
  activeAppId,
  state,
  shards,
  ciRepos,
}: {
  apps: readonly AppEntry[];
  activeAppId: string | null;
  state: ClusterState | null | undefined;
  shards: readonly DoShardStatus[] | null | undefined;
  ciRepos: readonly CiRepoState[] | null | undefined;
}): PaletteIndex {
  const rootItems: GotoItem[] = [];
  const scopes: Record<string, PaletteScope> = {};

  // Pin active app's sub-areas at the very top when browsing an app.
  const activeApp = activeAppId ? apps.find((a) => a.id === activeAppId) : undefined;
  if (activeApp) {
    rootItems.push(...buildAppSubItems(activeApp, `Current App · ${activeApp.name}`, false));
  }

  rootItems.push({
    id: 'nav:all-apps',
    section: 'Apps',
    title: 'All Apps',
    subtitle: `${apps.filter((a) => !a.internal).length} apps`,
    badge: 'home',
    keywords: 'all apps home dashboard overview list',
    target: { to: '/apps' },
  });

  // Apps + per-app sub-area scopes
  for (const app of apps) {
    const scopeId = `app:${app.id}`;
    scopes[scopeId] = {
      id: scopeId,
      label: app.name,
      items: buildAppSubItems(app, app.name, false),
    };
    const svcNames = app.services.map((s) => s.name).join(' ');
    const workerNames = app.workers.map((w) => w.name).join(' ');
    rootItems.push({
      id: `app:${app.id}`,
      section: app.internal ? 'Internal Apps' : 'Apps',
      title: app.name,
      subtitle:
        app.nativeDesc ??
        `${app.services.length} svc · ${app.workers.length} worker · ${app.dbs.length} db · ${app.dos.length} DO`,
      badge: app.envName ?? (app.internal ? 'internal' : 'app'),
      keywords: `${app.id} ${app.name} ${app.groupName} ${app.envName ?? ''} ${svcNames} ${workerNames}`,
      target: { to: '/apps/$appId', params: { appId: app.id } },
      scopeId,
      scopeLabel: app.name,
      searchOnly: app.internal,
    });
    // Also expose app sub-areas directly in search results when typing
    rootItems.push(...buildAppSubItems(app, 'App Sub-areas', true));
  }

  // System scopes + sub-areas
  const sortedRepos = sortCiReposDesc(ciRepos ?? []);
  const ciSubItems: GotoItem[] = [
    {
      id: 'sys:ci:all',
      section: 'CI Pipelines',
      title: 'All CI Pipelines',
      subtitle: `${sortedRepos.length} repositories`,
      badge: 'nix',
      keywords: 'ci pipelines nix builds runs checks',
      target: { to: '/system/ci' },
    },
  ];
  for (const r of sortedRepos) {
    ciSubItems.push({
      id: `sys:ci:repo:${r.repo}`,
      section: 'CI Repositories',
      title: r.repo,
      subtitle: `${r.recent_runs.length} recent runs`,
      badge: 'repo',
      keywords: `ci repo ${r.repo} pipeline`,
      target: { to: '/system/ci', search: { repo: r.repo } },
    });
    const [owner, name] = splitRepo(r.repo);
    for (const run of sortCiRunsDesc(r.recent_runs).slice(0, 12)) {
      ciSubItems.push({
        id: `sys:ci:run:${r.repo}:${run.run_id}`,
        section: 'Recent CI Runs',
        title: `${r.repo} · ${run.run_id}`,
        subtitle: `${run.git_ref ?? ''} ${run.git_rev ? run.git_rev.slice(0, 8) : ''}`.trim() || run.flake_ref,
        badge: run.status,
        keywords: `ci run ${r.repo} ${run.run_id} ${run.git_ref ?? ''} ${run.git_rev ?? ''} ${run.status}`,
        target: {
          to: '/system/ci/$owner/$repo/runs/$runId',
          params: { owner, repo: name, runId: run.run_id },
        },
      });
    }
  }
  scopes['sys:ci'] = { id: 'sys:ci', label: 'CI Pipelines', items: ciSubItems };

  const sandboxesSubItems: GotoItem[] = [
    {
      id: 'sys:sb:sessions',
      section: 'Ephemeral Sandboxes',
      title: 'Live Sandbox Sessions',
      subtitle: 'idle-reaped HTTP preview sandboxes',
      badge: 'sessions',
      keywords: 'sandboxes sandbox live preview sessions',
      target: { to: '/system/sandboxes', search: { tab: 'sessions' } },
    },
    {
      id: 'sys:sb:execs',
      section: 'Ephemeral Sandboxes',
      title: 'Recent Sandbox Execs',
      subtitle: 'one-shot sandbox runs, exit codes & captured layers',
      badge: 'execs',
      keywords: 'sandboxes sandbox execs runs history layers egress',
      target: { to: '/system/sandboxes', search: { tab: 'execs' } },
    },
    {
      id: 'sys:sb:caps',
      section: 'Ephemeral Sandboxes',
      title: 'Sandbox Capabilities',
      subtitle: 'workloads allowed to spawn sandboxes & egress rules',
      badge: 'caps',
      keywords: 'sandboxes sandbox capabilities limits egress databases',
      target: { to: '/system/sandboxes', search: { tab: 'capabilities' } },
    },
  ];
  scopes['sys:sandboxes'] = {
    id: 'sys:sandboxes',
    label: 'Sandboxes',
    items: sandboxesSubItems,
  };

  const telemetrySubItems: GotoItem[] = [
    {
      id: 'sys:tel:logs',
      section: 'Logs & Traces',
      title: 'Telemetry Logs',
      subtitle: 'cluster-wide structured logs',
      badge: 'logs',
      keywords: 'telemetry logs otel structured',
      target: { to: '/system/telemetry', search: { tab: 'logs' } },
    },
    {
      id: 'sys:tel:live',
      section: 'Logs & Traces',
      title: 'Telemetry Live Tail (SSE)',
      subtitle: 'stream live OTLP log events',
      badge: 'live',
      keywords: 'telemetry logs live tail sse stream',
      target: { to: '/system/telemetry', search: { tab: 'logs', live: true } },
    },
    {
      id: 'sys:tel:traces',
      section: 'Logs & Traces',
      title: 'Distributed Traces',
      subtitle: 'trace waterfall & span inspector',
      badge: 'traces',
      keywords: 'telemetry traces spans waterfall otel',
      target: { to: '/system/telemetry', search: { tab: 'traces' } },
    },
  ];
  scopes['sys:telemetry'] = { id: 'sys:telemetry', label: 'Logs & Traces', items: telemetrySubItems };

  const streamNames = ['_events', ...Object.keys(state?.streams ?? {}).filter((n) => n !== '_events').sort()];
  const streamsSubItems: GotoItem[] = [
    {
      id: 'sys:streams:all',
      section: 'Streams',
      title: 'All Streams',
      subtitle: `${streamNames.length} streams`,
      badge: 'streams',
      keywords: 'streams topics partitions offsets kafka',
      target: { to: '/system/streams' },
    },
    ...streamNames.map<GotoItem>((name) => ({
      id: `sys:stream:${name}`,
      section: 'Streams',
      title: name,
      subtitle: name === '_events' ? 'system event stream' : 'partitioned append-only stream',
      badge: 'stream',
      keywords: `stream ${name} tail partition offset`,
      target: { to: '/system/streams/$streamName', params: { streamName: name } },
    })),
  ];
  scopes['sys:streams'] = { id: 'sys:streams', label: 'Streams', items: streamsSubItems };

  const nodes = Object.values(state?.nodes ?? {}).sort((a, b) => a.id - b.id);
  const clusterSubItems: GotoItem[] = [
    {
      id: 'sys:cluster:nodes',
      section: 'Cluster & Nodes',
      title: 'Cluster Nodes',
      subtitle: `${nodes.length} nodes`,
      badge: 'nodes',
      keywords: 'cluster nodes wireguard hosts memory cpu disk',
      target: { to: '/system/cluster', search: { tab: 'nodes' } },
    },
    {
      id: 'sys:cluster:raft',
      section: 'Cluster & Nodes',
      title: 'Raft Consensus',
      subtitle: 'leader, term, applied index, membership',
      badge: 'raft',
      keywords: 'cluster raft consensus leader term voters',
      target: { to: '/system/cluster', search: { tab: 'raft' } },
    },
    {
      id: 'sys:cluster:routes',
      section: 'Cluster & Nodes',
      title: 'Ingress Routes',
      subtitle: 'domains, TLS certificates & backends',
      badge: 'routes',
      keywords: 'cluster routes ingress domains tls acme',
      target: { to: '/system/cluster', search: { tab: 'routes' } },
    },
    ...nodes.map<GotoItem>((n) => ({
      id: `sys:cluster:node:${n.id}`,
      section: 'Nodes',
      title: `Node ${n.id}${n.labels?.region ? ` · ${n.labels.region}` : ''}`,
      subtitle: `${n.status} · ${n.role} · ${n.wg_ip || n.control_addr}`,
      badge: n.status,
      keywords: `node ${n.id} ${n.role} ${Object.values(n.labels ?? {}).join(' ')} ${n.wg_ip} ${n.control_addr}`,
      target: { to: '/system/cluster', search: { tab: 'nodes', node: n.id } },
    })),
  ];
  scopes['sys:cluster'] = { id: 'sys:cluster', label: 'Cluster & Nodes', items: clusterSubItems };

  const kvSubItems: GotoItem[] = [
    {
      id: 'sys:kv:keys',
      section: 'KV & Leases',
      title: 'Coordination KV Store',
      subtitle: `${Object.keys(state?.kv ?? {}).length} keys`,
      badge: 'kv',
      keywords: 'kv store keys cas coordination',
      target: { to: '/system/kv', search: { tab: 'kv' } },
    },
    {
      id: 'sys:kv:leases',
      section: 'KV & Leases',
      title: 'Distributed Leases',
      subtitle: `${Object.keys(state?.leases ?? {}).length} active leases`,
      badge: 'leases',
      keywords: 'leases locks fencing tokens distributed',
      target: { to: '/system/kv', search: { tab: 'leases' } },
    },
  ];
  scopes['sys:kv'] = { id: 'sys:kv', label: 'KV & Leases', items: kvSubItems };

  const storageSubItems: GotoItem[] = [
    {
      id: 'sys:storage:shards',
      section: 'Storage & Shards',
      title: 'DO Storage Shards',
      subtitle: `${shards?.length ?? 0} shards`,
      badge: 'shards',
      keywords: 'storage shards durable objects multi-raft wal',
      target: { to: '/system/storage', search: { tab: 'shards' } },
    },
    {
      id: 'sys:storage:caches',
      section: 'Storage & Shards',
      title: 'Local Node Caches',
      subtitle: 'page cache, WAL buffer, disk usage',
      badge: 'caches',
      keywords: 'storage caches disk memory pages',
      target: { to: '/system/storage', search: { tab: 'caches' } },
    },
    {
      id: 'sys:storage:cas',
      section: 'Storage & Shards',
      title: 'CAS & Garbage Collection',
      subtitle: 'content-addressed S3 blobs & layers',
      badge: 'cas',
      keywords: 'storage cas gc blobs layers s3',
      target: { to: '/system/storage', search: { tab: 'cas' } },
    },
  ];
  scopes['sys:storage'] = { id: 'sys:storage', label: 'Storage & Shards', items: storageSubItems };

  const systemRoot: GotoItem[] = [
    {
      id: 'sys:ci',
      section: 'System',
      title: 'CI Pipelines',
      subtitle: `${sortedRepos.length} repos · Nix DAG & waterfall`,
      badge: 'nix',
      keywords: 'system ci pipelines nix builds checks',
      target: { to: '/system/ci' },
      scopeId: 'sys:ci',
      scopeLabel: 'CI Pipelines',
    },
    {
      id: 'sys:sandboxes',
      section: 'System',
      title: 'Ephemeral Sandboxes',
      subtitle: 'live preview sessions, execs & capabilities',
      badge: 'sandbox',
      keywords: 'system sandboxes sandbox ephemeral preview execs overlayfs',
      target: { to: '/system/sandboxes' },
      scopeId: 'sys:sandboxes',
      scopeLabel: 'Sandboxes',
    },
    {
      id: 'sys:telemetry',
      section: 'System',
      title: 'Logs & Traces',
      subtitle: 'OTLP logs, live SSE tail, trace waterfall',
      badge: 'otel',
      keywords: 'system telemetry logs traces otel sse',
      target: { to: '/system/telemetry' },
      scopeId: 'sys:telemetry',
      scopeLabel: 'Logs & Traces',
    },
    {
      id: 'sys:streams',
      section: 'System',
      title: 'Streams',
      subtitle: `${streamNames.length} streams · partition reader & SSE tail`,
      badge: 'streams',
      keywords: 'system streams topics events',
      target: { to: '/system/streams' },
      scopeId: 'sys:streams',
      scopeLabel: 'Streams',
    },
    {
      id: 'sys:cluster',
      section: 'System',
      title: 'Cluster & Nodes',
      subtitle: `${nodes.length} nodes · Raft & Ingress routes`,
      badge: 'cluster',
      keywords: 'system cluster nodes raft routes ingress',
      target: { to: '/system/cluster' },
      scopeId: 'sys:cluster',
      scopeLabel: 'Cluster & Nodes',
    },
    {
      id: 'sys:kv',
      section: 'System',
      title: 'KV & Leases',
      subtitle: 'coordination KV & fencing leases',
      badge: 'kv',
      keywords: 'system kv leases locks',
      target: { to: '/system/kv' },
      scopeId: 'sys:kv',
      scopeLabel: 'KV & Leases',
    },
    {
      id: 'sys:storage',
      section: 'System',
      title: 'Storage & Shards',
      subtitle: `${shards?.length ?? 0} shards · caches & CAS`,
      badge: 'storage',
      keywords: 'system storage shards caches cas s3',
      target: { to: '/system/storage' },
      scopeId: 'sys:storage',
      scopeLabel: 'Storage & Shards',
    },
    {
      id: 'sys:alerts',
      section: 'System',
      title: 'Alerts',
      subtitle: 'active alerts, Slack webhook & history',
      badge: 'alerts',
      keywords: 'system alerts slack disk cpu memory degraded health',
      target: { to: '/system/alerts' },
    },
    {
      id: 'sys:auth',
      section: 'System',
      title: 'Edge Auth',
      subtitle: 'realms, passkey invites, users, roles & revocation',
      badge: 'auth',
      keywords: 'system auth passkey oidc realms users invites sessions revoke',
      target: { to: '/system/auth' },
    },
    {
      id: 'sys:cost',
      section: 'System',
      title: 'Cost (AWS S3)',
      subtitle: 'per-node & per-subsystem S3 spend',
      badge: 'cost',
      keywords: 'system cost s3 aws billing spend money',
      target: { to: '/system/cost' },
    },
  ];
  rootItems.push(...systemRoot);

  // Also include System sub-areas (repos, runs, streams, tabs, nodes) as search-only at root.
  for (const sub of [
    ...ciSubItems.slice(1),
    ...sandboxesSubItems,
    ...telemetrySubItems,
    ...streamsSubItems.slice(1),
    ...clusterSubItems,
    ...kvSubItems,
    ...storageSubItems,
  ]) {
    rootItems.push({ ...sub, searchOnly: true });
  }

  return { rootItems, scopes };
}

function fuzzyScore(needle: string, haystack: string): number {
  if (!needle) return 0;
  const idx = haystack.indexOf(needle);
  if (idx === 0) return 100;
  if (idx > 0) {
    const prev = haystack[idx - 1];
    return prev === ' ' || prev === '/' || prev === '-' || prev === '_' || prev === '@' || prev === '.'
      ? 80
      : 60;
  }
  // Subsequence fallback
  let j = 0;
  for (let i = 0; i < haystack.length && j < needle.length; i++) {
    if (haystack[i] === needle[j]) j++;
  }
  return j === needle.length ? 25 : 0;
}

export function filterPaletteItems(items: readonly GotoItem[], rawQuery: string, limit = 30): GotoItem[] {
  const q = rawQuery.trim().toLowerCase();
  if (!q) {
    return items.filter((it) => !it.searchOnly).slice(0, limit);
  }
  const tokens = q.split(/\s+/).filter(Boolean);
  const scored: Array<{ item: GotoItem; score: number }> = [];
  for (const item of items) {
    const title = item.title.toLowerCase();
    const sub = (item.subtitle ?? '').toLowerCase();
    const badge = (item.badge ?? '').toLowerCase();
    const kw = item.keywords.toLowerCase();
    const full = `${title} ${sub} ${badge} ${kw}`;
    let total = 0;
    let ok = true;
    for (const tok of tokens) {
      const ts = fuzzyScore(tok, title);
      const bs = badge ? fuzzyScore(tok, badge) : 0;
      const fs = fuzzyScore(tok, full);
      const best = Math.max(ts * 2, bs * 1.8, fs);
      if (best === 0) {
        ok = false;
        break;
      }
      total += best;
    }
    if (!ok) continue;
    // Slight preference for primary items over deep search-only items on exact tie
    if (!item.searchOnly) total += 5;
    scored.push({ item, score: total });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit).map((x) => x.item);
}
