import { useQuery } from '@tanstack/react-query';
import { apiFetch, fetchEdgeSession } from './client';
import type {
  AlertsResponse,
  AuthRealmSpec,
  AuthUserView,
  CiRepoState,
  ClusterS3CostResponse,
  ClusterSandboxesResponse,
  DoShardStatus,
  MetricsResponse,
  StateResponse,
  StreamsListResponse,
} from './generated';

export const queryKeys = {
  state: ['state'] as const,
  metrics: ['metrics'] as const,
  alerts: ['alerts'] as const,
  authMe: ['auth', 'me'] as const,
  authRealms: ['auth', 'realms'] as const,
  authUsers: (realm: string) => ['auth', 'users', realm] as const,
  doShards: ['do', 'shards'] as const,
  costs: ['costs'] as const,
  sandboxes: ['sandboxes'] as const,
  ciRepos: ['ci', 'repos'] as const,
  ciRun: (owner: string, repo: string, runId: string) => ['ci', 'run', owner, repo, runId] as const,
  ciPubkey: ['nix-cache', 'pubkey'] as const,
  streams: ['streams'] as const,
  streamRead: (name: string, params: Record<string, unknown>) => ['streams', name, 'read', params] as const,
  logs: (service: string, alloc?: string) => ['logs', service, alloc ?? 'all'] as const,
  doObjects: (params: Record<string, unknown>) => ['do', 'objects', params] as const,
  doState: (worker: string, cls: string, id: string, lsn?: number) =>
    ['do', 'state', worker, cls, id, lsn ?? 'latest'] as const,
  wfView: (cls: string, id: string) => ['wf', 'view', cls, id] as const,
  telemetryLogs: (params: Record<string, unknown>) => ['telemetry', 'logs', params] as const,
  telemetryTraces: (params: Record<string, unknown>) => ['telemetry', 'traces', params] as const,
  telemetryTrace: (traceId: string) => ['telemetry', 'trace', traceId] as const,
};

export function useClusterState(refetchInterval = 2500) {
  return useQuery({
    queryKey: queryKeys.state,
    queryFn: ({ signal }) => apiFetch<StateResponse>('GET', '/v1/state', undefined, signal),
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useMetrics(enabled = true, refetchInterval = 2500) {
  return useQuery({
    queryKey: queryKeys.metrics,
    queryFn: ({ signal }) => apiFetch<MetricsResponse>('GET', '/v1/metrics', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useDoShards(enabled = true, refetchInterval = 4000) {
  return useQuery({
    queryKey: queryKeys.doShards,
    queryFn: ({ signal }) => apiFetch<DoShardStatus[]>('GET', '/v1/do/shards', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useCosts(enabled = true, refetchInterval = 10_000) {
  return useQuery({
    queryKey: queryKeys.costs,
    queryFn: ({ signal }) => apiFetch<ClusterS3CostResponse>('GET', '/v1/costs', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useCiRepos(enabled = true, refetchInterval = 4000) {
  return useQuery({
    queryKey: queryKeys.ciRepos,
    queryFn: ({ signal }) => apiFetch<CiRepoState[]>('GET', '/v1/ci/repos', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useStreamsList(enabled = true, refetchInterval = 5000) {
  return useQuery({
    queryKey: queryKeys.streams,
    queryFn: ({ signal }) => apiFetch<StreamsListResponse>('GET', '/v1/streams', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useSandboxes(enabled = true, refetchInterval = 3000) {
  return useQuery({
    queryKey: queryKeys.sandboxes,
    queryFn: ({ signal }) =>
      apiFetch<ClusterSandboxesResponse>('GET', '/v1/sandboxes', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useAlerts(enabled = true, refetchInterval = 10_000) {
  return useQuery({
    queryKey: queryKeys.alerts,
    queryFn: ({ signal }) => apiFetch<AlertsResponse>('GET', '/v1/alerts', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useAuthMe(enabled = true) {
  return useQuery({
    queryKey: queryKeys.authMe,
    queryFn: ({ signal }) => fetchEdgeSession(signal),
    enabled,
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
    retry: false,
  });
}

export function useAuthRealms(enabled = true, refetchInterval = 10_000) {
  return useQuery({
    queryKey: queryKeys.authRealms,
    queryFn: ({ signal }) => apiFetch<AuthRealmSpec[]>('GET', '/v1/auth/realms', undefined, signal),
    enabled,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useAuthUsers(realm: string | null, enabled = true, refetchInterval = 10_000) {
  return useQuery({
    queryKey: queryKeys.authUsers(realm ?? ''),
    queryFn: ({ signal }) =>
      apiFetch<AuthUserView[]>(
        'GET',
        `/v1/auth/realms/${encodeURIComponent(realm ?? '')}/users`,
        undefined,
        signal,
      ),
    enabled: enabled && !!realm,
    refetchInterval,
    refetchIntervalInBackground: false,
  });
}
