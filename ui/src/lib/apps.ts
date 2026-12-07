import type {
  Alloc,
  ClusterState,
  Database,
  DoObjectStatus,
  DoShardStatus,
  Route,
  Service,
  Worker,
  WorkerRoute,
} from '../api/generated';
import { fmtAllocDesired } from './format';

export interface ParsedDoKey {
  worker: string;
  cls: string;
  id: string;
}

export interface FlattenedDoObject extends DoObjectStatus {
  shard_id: number;
  worker: string;
  cls: string;
  id: string;
  ns: string | null;
  name: string;
}

export interface AppEntry {
  id: string;
  name: string;
  groupName: string;
  envName: string | null;
  internal: boolean;
  nativeDesc: string | null;
  service: Service | null;
  services: Service[];
  worker: Worker | null;
  workers: Worker[];
  dbs: Database[];
  allocs: Alloc[];
  workflows: FlattenedDoObject[];
  schedules: FlattenedDoObject[];
  taskQueues: FlattenedDoObject[];
  dos: FlattenedDoObject[];
  routes: Array<Route | WorkerRoute>;
  healthyAllocs: number;
  targetReplicas: number;
}

export interface AppGroup {
  name: string;
  internal: boolean;
  grouped: boolean;
  envs: AppEntry[];
}

export function parseDoKey(rawKey: string | null | undefined): ParsedDoKey {
  const s = String(rawKey ?? '');
  const p1 = s.indexOf('/');
  if (p1 < 0) return { worker: s, cls: '', id: '' };
  const worker = s.slice(0, p1);
  const rest = s.slice(p1 + 1);
  const p2 = rest.indexOf('/');
  if (p2 < 0) return { worker, cls: rest, id: '' };
  return { worker, cls: rest.slice(0, p2), id: rest.slice(p2 + 1) };
}

export function allDoObjects(shards: DoShardStatus[] | null | undefined): FlattenedDoObject[] {
  const out: FlattenedDoObject[] = [];
  for (const sh of shards ?? []) {
    for (const o of sh.objects ?? []) {
      const p = parseDoKey(o.key);
      let ns: string | null = null;
      let name = p.id;
      if (p.worker === '_temporal') {
        const sl = p.id.indexOf('/');
        ns = sl >= 0 ? p.id.slice(0, sl) : p.id;
        name = sl >= 0 ? p.id.slice(sl + 1) : p.id;
      }
      out.push({ ...o, shard_id: sh.shard_id, worker: p.worker, cls: p.cls, id: p.id, ns, name });
    }
  }
  return out;
}

export function envAppId(app: string, stage: string): string {
  return `${app}@${stage}`;
}

export function standaloneAppId(name: string): string {
  return name;
}

export function shortComponentLabel(
  fullName: string,
  groupName: string,
  envName: string | null,
): string {
  if (!fullName) return '';
  const prefixes: string[] = [];
  if (groupName && envName) prefixes.push(`${groupName}-${envName}-`);
  if (groupName) prefixes.push(`${groupName}-`);
  for (const p of prefixes) {
    if (fullName.startsWith(p) && fullName.length > p.length) {
      return fullName.slice(p.length);
    }
  }
  return fullName;
}

function extractAppGroup(spec?: { app?: string | null; environment?: string | null }): {
  app: string;
  stage: string;
} | null {
  const app = spec?.app ?? null;
  if (!app) return null;
  return { app, stage: spec?.environment || 'default' };
}

export function buildApps(
  state: ClusterState | null | undefined,
  shards: DoShardStatus[] | null | undefined,
  opts: { showInternal?: boolean } = {},
): AppEntry[] {
  const showInternal = !!opts.showInternal;
  const services = state?.services ?? {};
  const workers = state?.workers ?? {};
  const dbs = state?.databases ?? {};
  const allocs = Object.values(state?.allocs ?? {});
  const dos = allDoObjects(shards);

  const workerGroups = new Map<string, { app: string; stage: string }>();
  for (const w of Object.values(workers)) {
    const g = extractAppGroup(w.spec);
    if (g) workerGroups.set(w.name, g);
  }
  const workerRefGroups = new Map<string, Map<string, { app: string; stage: string }>>();
  for (const svc of Object.values(services)) {
    const g = extractAppGroup(svc.spec);
    if (!g) continue;
    const key = envAppId(g.app, g.stage);
    for (const cap of svc.spec.capabilities?.dos ?? []) {
      if (!cap.worker || workerGroups.has(cap.worker)) continue;
      let refs = workerRefGroups.get(cap.worker);
      if (!refs) {
        refs = new Map();
        workerRefGroups.set(cap.worker, refs);
      }
      refs.set(key, g);
    }
  }
  for (const [wName, refs] of workerRefGroups.entries()) {
    if (refs.size === 1) {
      const only = refs.values().next().value;
      if (only) workerGroups.set(wName, only);
    }
  }

  const appsMap = new Map<string, AppEntry>();
  const ensure = (id: string, groupName: string, envName: string | null): AppEntry => {
    let existing = appsMap.get(id);
    if (!existing) {
      existing = {
        id,
        name: envName ? `${groupName} / ${envName}` : groupName,
        groupName,
        envName,
        internal: groupName.startsWith('_'),
        nativeDesc: null,
        service: null,
        services: [],
        worker: null,
        workers: [],
        dbs: [],
        allocs: [],
        workflows: [],
        schedules: [],
        taskQueues: [],
        dos: [],
        routes: [],
        healthyAllocs: 0,
        targetReplicas: 0,
      };
      appsMap.set(id, existing);
    }
    return existing;
  };
  const ensureEnv = (app: string, stage: string) => ensure(envAppId(app, stage), app, stage);
  const ensureStandalone = (name: string) => ensure(standaloneAppId(name), name, null);

  for (const svc of Object.values(services)) {
    const g = extractAppGroup(svc.spec);
    const a = g ? ensureEnv(g.app, g.stage) : ensureStandalone(svc.name);
    if (!a.service) a.service = svc;
    a.services.push(svc);
    a.targetReplicas += svc.spec.replicas || 0;
    a.routes.push(...(svc.spec.routes ?? []));
    const svcAllocs = allocs.filter((x) => x.service === svc.name);
    a.allocs.push(...svcAllocs);
    a.healthyAllocs += svcAllocs.filter(
      (x) => fmtAllocDesired(x.desired) === 'Run' && x.observed === 'Healthy',
    ).length;
    for (const dbName of [
      ...(svc.spec.databases ?? []),
      ...(svc.spec.capabilities?.databases ?? []),
    ]) {
      const db = dbs[dbName];
      if (db && !a.dbs.some((d) => d.spec.name === dbName)) a.dbs.push(db);
    }
  }

  for (const w of Object.values(workers)) {
    const g = workerGroups.get(w.name);
    const a = g ? ensureEnv(g.app, g.stage) : ensureStandalone(w.name);
    if (!a.worker) a.worker = w;
    a.workers.push(w);
    a.routes.push(...(w.spec.routes ?? []));
    for (const dbName of [
      ...(w.spec.databases ?? []),
      ...(w.spec.capabilities?.databases ?? []),
    ]) {
      const db = dbs[dbName];
      if (db && !a.dbs.some((d) => d.spec.name === dbName)) a.dbs.push(db);
    }
  }

  const claimedDbs = new Set([...appsMap.values()].flatMap((a) => a.dbs.map((d) => d.spec.name)));
  for (const db of Object.values(dbs)) {
    const n = db.spec.name;
    if (!n || claimedDbs.has(n)) continue;
    const matchingEnvs = [...appsMap.values()].filter(
      (a) => a.groupName === n && a.envName !== null,
    );
    if (matchingEnvs.length) {
      for (const a of matchingEnvs) a.dbs.push(db);
    } else {
      ensureStandalone(n).dbs.push(db);
    }
  }

  if (showInternal) {
    ensureStandalone('_ci').nativeDesc = 'Native CI · Index · Repo · Run';
    ensureStandalone('_temporal').nativeDesc =
      'Native Temporal · Workflow · Schedule · TaskQueue';
  }

  for (const o of dos) {
    if (o.worker === '_temporal') {
      const ns = o.ns || 'default';
      let targets: AppEntry[] = [];
      const slash = ns.indexOf('/');
      if (slash > 0) {
        const maybeEnv = appsMap.get(envAppId(ns.slice(0, slash), ns.slice(slash + 1)));
        if (maybeEnv) targets = [maybeEnv];
      }
      if (!targets.length) {
        const groupedMatches = [...appsMap.values()].filter(
          (a) => a.groupName === ns && a.envName !== null,
        );
        targets = groupedMatches.length ? groupedMatches : [ensureStandalone(ns)];
      }
      if (showInternal) {
        const internalTemporal = ensureStandalone('_temporal');
        if (!targets.includes(internalTemporal)) targets = [...targets, internalTemporal];
      }
      for (const a of targets) {
        if (o.cls === 'Workflow') a.workflows.push(o);
        else if (o.cls === 'Schedule') a.schedules.push(o);
        else if (o.cls === 'TaskQueue') a.taskQueues.push(o);
        a.dos.push(o);
      }
    } else if (o.worker.startsWith('_')) {
      if (showInternal) ensureStandalone(o.worker).dos.push(o);
    } else if (workers[o.worker]) {
      const g = workerGroups.get(o.worker);
      const a = g ? ensureEnv(g.app, g.stage) : ensureStandalone(o.worker);
      a.dos.push(o);
    }
  }

  return [...appsMap.values()]
    .filter((a) => showInternal || !a.internal)
    .sort((a, b) =>
      a.internal === b.internal ? a.id.localeCompare(b.id) : a.internal ? 1 : -1,
    );
}

const envRank = (n: string | null): number =>
  n === 'prod' || n === 'production' || n === 'main'
    ? 0
    : n === 'staging'
      ? 1
      : n
        ? 2
        : 3;

export function buildAppGroups(apps: AppEntry[]): AppGroup[] {
  const map = new Map<string, AppGroup>();
  for (const e of apps) {
    let g = map.get(e.groupName);
    if (!g) {
      g = { name: e.groupName, internal: e.internal, grouped: false, envs: [] };
      map.set(e.groupName, g);
    }
    if (e.envName !== null) g.grouped = true;
    g.envs.push(e);
  }
  for (const g of map.values()) {
    g.envs.sort((a, b) => {
      const d = envRank(a.envName) - envRank(b.envName);
      return d !== 0 ? d : (a.envName ?? '').localeCompare(b.envName ?? '');
    });
  }
  return [...map.values()].sort((a, b) =>
    a.internal === b.internal ? a.name.localeCompare(b.name) : a.internal ? 1 : -1,
  );
}

export function findApp(apps: AppEntry[], appId: string): AppEntry | undefined {
  const normalized = appId.startsWith('standalone:')
    ? appId.slice('standalone:'.length)
    : appId.startsWith('env:')
      ? appId.slice('env:'.length).replace('/', '@')
      : appId;
  return apps.find(
    (a) =>
      a.id === normalized || a.id === appId || a.groupName === normalized || a.name === normalized,
  );
}
