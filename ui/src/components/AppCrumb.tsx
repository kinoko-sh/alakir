import { useMemo } from 'react';
import { Link } from '@tanstack/react-router';
import { useClusterState, useDoShards } from '../api/queries';
import { buildApps, findApp, type AppEntry } from '../lib/apps';

export function useResolvedApp(appId: string): {
  app: AppEntry | undefined;
  isLoading: boolean;
} {
  const stateQuery = useClusterState();
  const shardsQuery = useDoShards();
  const app = useMemo(() => {
    const all = buildApps(stateQuery.data?.state, shardsQuery.data, { showInternal: true });
    return findApp(all, appId);
  }, [stateQuery.data, shardsQuery.data, appId]);
  return { app, isLoading: stateQuery.isLoading };
}

export function AppCrumb({
  app,
  appId,
  tail,
  sub,
}: {
  app?: AppEntry;
  appId: string;
  tail?: React.ReactNode;
  sub?: string;
}) {
  return (
    <>
      <Link to="/apps">Apps</Link>
      <span className="sep">/</span>
      {app?.envName ? (
        <>
          <Link to="/apps/$appId" params={{ appId }}>
            {app.groupName}
          </Link>
          <span className="sep">/</span>
          <span>{app.envName}</span>
        </>
      ) : (
        <Link to="/apps/$appId" params={{ appId }}>
          {app?.name ?? appId}
        </Link>
      )}
      {tail && (
        <>
          <span className="sep">/</span>
          {tail}
        </>
      )}
      {sub && <span className="sub">{sub}</span>}
    </>
  );
}
