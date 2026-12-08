import { createRootRoute, createRoute, createRouter, Navigate } from '@tanstack/react-router';
import { Shell } from './components/Shell';
import { AllAppsPage } from './pages/AllAppsPage';
import { AppDatabaseDetailPage, AppDatabasesPage } from './pages/AppDatabasesPage';
import { AppDeploysPage } from './pages/AppDeploysPage';
import { AppDoDetailPage, AppDosPage } from './pages/AppDosPage';
import { AppLogsPage } from './pages/AppLogsPage';
import { AppOverviewPage } from './pages/AppOverviewPage';
import { AppSecretsPage } from './pages/AppSecretsPage';
import { AppWorkflowDetailPage, AppWorkflowsPage } from './pages/AppWorkflowsPage';
import { SysAlertsPage } from './pages/SysAlertsPage';
import { SysAuthPage } from './pages/SysAuthPage';
import { SysCiFuzzMockPage, SysCiPage, SysCiRunPage } from './pages/SysCiPage';
import { SysClusterPage } from './pages/SysClusterPage';
import { SysCostPage } from './pages/SysCostPage';
import { SysKvPage } from './pages/SysKvPage';
import { AppSandboxesPage, SysSandboxesPage } from './pages/SysSandboxesPage';
import { SysStoragePage } from './pages/SysStoragePage';
import { SysStreamDetailPage, SysStreamsPage } from './pages/SysStreamsPage';
import { SysTelemetryPage, SysTelemetryTracePage } from './pages/SysTelemetryPage';
import { boolParam, enumParam, intParam, rawStrParam, strParam } from './lib/search';

export interface AppsSearch {
  internal?: boolean;
  q?: string;
}
export interface AppOverviewSearch {
  svc?: string;
}
export interface AppDeploysSearch {
  svc?: string;
  gen?: number;
}
export interface AppLogsSearch {
  svc?: string;
  alloc?: string;
  q?: string;
  live?: boolean;
}
export interface AppSecretsSearch {
  q?: string;
  secret?: string;
}
export interface AppDatabasesSearch {
  q?: string;
}
export interface AppDatabaseDetailSearch {
  branch?: string;
  tab?: 'branches' | 'sql';
  sql?: string;
}
export interface AppWorkflowsSearch {
  cls?: string;
  state?: string;
  q?: string;
  page?: number;
}
export interface AppWorkflowDetailSearch {
  tab?: 'timeline' | 'state' | 'history';
  step?: string;
}
export interface AppDosSearch {
  worker?: string;
  cls?: string;
  state?: string;
  q?: string;
  page?: number;
}
export interface AppDoDetailSearch {
  tab?: 'state' | 'http' | 'fork';
  lsn?: number;
  path?: string;
}
export interface AppSandboxesSearch {
  tab?: 'sessions' | 'execs' | 'capabilities';
  q?: string;
  exec?: string;
}
export interface SysSandboxesSearch {
  tab?: 'sessions' | 'execs' | 'capabilities';
  node?: number;
  service?: string;
  q?: string;
  exec?: string;
}
export interface SysCiSearch {
  repo?: string;
}
export interface SysCiRunSearch {
  tab?: 'dag' | 'waterfall' | 'fuzz' | 'logs';
  node?: string;
}
export interface SysTelemetrySearch {
  tab?: 'logs' | 'traces';
  service?: string;
  level?: string;
  q?: string;
  live?: boolean;
  since?: string;
  logId?: string;
}
export interface SysTelemetryTraceSearch {
  span?: string;
}
export interface SysStreamsSearch {
  q?: string;
}
export interface SysStreamDetailSearch {
  partition?: number;
  offset?: number;
  key?: string;
  live?: boolean;
}
export interface SysClusterSearch {
  node?: number;
  tab?: 'nodes' | 'raft' | 'routes';
}
export interface SysKvSearch {
  tab?: 'kv' | 'leases';
  prefix?: string;
  key?: string;
  lease?: string;
}
export interface SysStorageSearch {
  tab?: 'shards' | 'caches' | 'cas';
  shard?: number;
  node?: number;
}
export interface SysCostSearch {
  node?: number;
  subsystem?: string;
}

const rootRoute = createRootRoute({
  component: Shell,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: () => <Navigate to="/apps" replace />,
});

const appsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps',
  validateSearch: (s: Record<string, unknown>): AppsSearch => ({
    internal: boolParam(s.internal),
    q: strParam(s.q),
  }),
  component: AllAppsPage,
});

const appOverviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId',
  validateSearch: (s: Record<string, unknown>): AppOverviewSearch => ({
    svc: strParam(s.svc),
  }),
  component: AppOverviewPage,
});

const appDeploysRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/deploys',
  validateSearch: (s: Record<string, unknown>): AppDeploysSearch => ({
    svc: strParam(s.svc),
    gen: intParam(s.gen, 1),
  }),
  component: AppDeploysPage,
});

const appLogsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/logs',
  validateSearch: (s: Record<string, unknown>): AppLogsSearch => ({
    svc: strParam(s.svc),
    alloc: strParam(s.alloc),
    q: strParam(s.q),
    live: boolParam(s.live),
  }),
  component: AppLogsPage,
});

const appSecretsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/secrets',
  validateSearch: (s: Record<string, unknown>): AppSecretsSearch => ({
    q: strParam(s.q),
    secret: strParam(s.secret),
  }),
  component: AppSecretsPage,
});

const appDatabasesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/databases',
  validateSearch: (s: Record<string, unknown>): AppDatabasesSearch => ({
    q: strParam(s.q),
  }),
  component: AppDatabasesPage,
});

const appDatabaseDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/databases/$dbName',
  validateSearch: (s: Record<string, unknown>): AppDatabaseDetailSearch => ({
    branch: strParam(s.branch),
    tab: enumParam(s.tab, ['branches', 'sql'] as const),
    sql: rawStrParam(s.sql),
  }),
  component: AppDatabaseDetailPage,
});

const appWorkflowsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/workflows',
  validateSearch: (s: Record<string, unknown>): AppWorkflowsSearch => ({
    cls: strParam(s.cls),
    state: strParam(s.state),
    q: strParam(s.q),
    page: intParam(s.page, 1),
  }),
  component: AppWorkflowsPage,
});

const appWorkflowDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/workflows/$wfCls/$wfId',
  validateSearch: (s: Record<string, unknown>): AppWorkflowDetailSearch => ({
    tab: enumParam(s.tab, ['timeline', 'state', 'history'] as const),
    step: strParam(s.step),
  }),
  component: AppWorkflowDetailPage,
});

const appDosRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/dos',
  validateSearch: (s: Record<string, unknown>): AppDosSearch => ({
    worker: strParam(s.worker),
    cls: strParam(s.cls),
    state: strParam(s.state),
    q: strParam(s.q),
    page: intParam(s.page, 1),
  }),
  component: AppDosPage,
});

const appDoDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/dos/$worker/$cls/$objectId',
  validateSearch: (s: Record<string, unknown>): AppDoDetailSearch => ({
    tab: enumParam(s.tab, ['state', 'http', 'fork'] as const),
    lsn: intParam(s.lsn, 0),
    path: strParam(s.path),
  }),
  component: AppDoDetailPage,
});

const appSandboxesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/apps/$appId/sandboxes',
  validateSearch: (s: Record<string, unknown>): AppSandboxesSearch => ({
    tab: enumParam(s.tab, ['sessions', 'execs', 'capabilities'] as const),
    q: strParam(s.q),
    exec: strParam(s.exec),
  }),
  component: AppSandboxesPage,
});

const sysSandboxesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/sandboxes',
  validateSearch: (s: Record<string, unknown>): SysSandboxesSearch => ({
    tab: enumParam(s.tab, ['sessions', 'execs', 'capabilities'] as const),
    node: intParam(s.node, 0),
    service: strParam(s.service),
    q: strParam(s.q),
    exec: strParam(s.exec),
  }),
  component: SysSandboxesPage,
});

const sysCiRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/ci',
  validateSearch: (s: Record<string, unknown>): SysCiSearch => ({
    repo: strParam(s.repo),
  }),
  component: SysCiPage,
});

const sysCiFuzzMockRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/ci/fuzz-mock',
  component: SysCiFuzzMockPage,
});

const sysCiRunRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/ci/$owner/$repo/runs/$runId',
  validateSearch: (s: Record<string, unknown>): SysCiRunSearch => ({
    tab: enumParam(s.tab, ['dag', 'waterfall', 'fuzz', 'logs'] as const),
    node: strParam(s.node),
  }),
  component: SysCiRunPage,
});

const sysTelemetryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/telemetry',
  validateSearch: (s: Record<string, unknown>): SysTelemetrySearch => ({
    tab: enumParam(s.tab, ['logs', 'traces'] as const),
    service: strParam(s.service),
    level: strParam(s.level),
    q: strParam(s.q),
    live: boolParam(s.live),
    since: strParam(s.since),
    logId: strParam(s.logId),
  }),
  component: SysTelemetryPage,
});

const sysTelemetryTraceRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/telemetry/traces/$traceId',
  validateSearch: (s: Record<string, unknown>): SysTelemetryTraceSearch => ({
    span: strParam(s.span),
  }),
  component: SysTelemetryTracePage,
});

const sysStreamsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/streams',
  validateSearch: (s: Record<string, unknown>): SysStreamsSearch => ({
    q: strParam(s.q),
  }),
  component: SysStreamsPage,
});

const sysStreamDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/streams/$streamName',
  validateSearch: (s: Record<string, unknown>): SysStreamDetailSearch => ({
    partition: intParam(s.partition, 0),
    offset: intParam(s.offset, 0),
    key: strParam(s.key),
    live: boolParam(s.live),
  }),
  component: SysStreamDetailPage,
});

const sysClusterRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/cluster',
  validateSearch: (s: Record<string, unknown>): SysClusterSearch => ({
    node: intParam(s.node, 0),
    tab: enumParam(s.tab, ['nodes', 'raft', 'routes'] as const),
  }),
  component: SysClusterPage,
});

const sysKvRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/kv',
  validateSearch: (s: Record<string, unknown>): SysKvSearch => ({
    tab: enumParam(s.tab, ['kv', 'leases'] as const),
    prefix: strParam(s.prefix),
    key: strParam(s.key),
    lease: strParam(s.lease),
  }),
  component: SysKvPage,
});

const sysStorageRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/storage',
  validateSearch: (s: Record<string, unknown>): SysStorageSearch => ({
    tab: enumParam(s.tab, ['shards', 'caches', 'cas'] as const),
    shard: intParam(s.shard, 0),
    node: intParam(s.node, 0),
  }),
  component: SysStoragePage,
});

const sysAlertsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/alerts',
  component: SysAlertsPage,
});

const sysAuthRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/auth',
  component: SysAuthPage,
});

const sysCostRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/system/cost',
  validateSearch: (s: Record<string, unknown>): SysCostSearch => ({
    node: intParam(s.node, 0),
    subsystem: strParam(s.subsystem),
  }),
  component: SysCostPage,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  appsRoute,
  appOverviewRoute,
  appDeploysRoute,
  appLogsRoute,
  appSecretsRoute,
  appDatabasesRoute,
  appDatabaseDetailRoute,
  appWorkflowsRoute,
  appWorkflowDetailRoute,
  appDosRoute,
  appDoDetailRoute,
  appSandboxesRoute,
  sysCiRoute,
  sysCiFuzzMockRoute,
  sysCiRunRoute,
  sysSandboxesRoute,
  sysTelemetryRoute,
  sysTelemetryTraceRoute,
  sysStreamsRoute,
  sysStreamDetailRoute,
  sysClusterRoute,
  sysKvRoute,
  sysStorageRoute,
  sysAlertsRoute,
  sysAuthRoute,
  sysCostRoute,
]);

const basepath = import.meta.env.BASE_URL.replace(/\/+$/, '') || '/';

export const router = createRouter({
  routeTree,
  basepath,
  defaultPreload: 'intent',
  pathParamsAllowedCharacters: ['@', ':'],
});

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }
}
