import { useMemo, useState } from 'react';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { useClusterState, useDoShards, useMetrics } from '../api/queries';
import { allDoObjects, buildAppGroups, buildApps, shortComponentLabel } from '../lib/apps';
import { useMetricsHistory } from '../lib/metricsHistory';
import { CreateDbModal, DeployServiceModal } from '../components/ActionModals';
import { Badge, EmptyState, StatCard } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

export function AllAppsPage() {
  const navigate = useNavigate({ from: '/apps' });
  const search = useSearch({ from: '/apps' });
  const showInternal = !!search.internal;
  const query = search.q ?? '';
  const [deployOpen, setDeployOpen] = useState(false);
  const [dbOpen, setDbOpen] = useState(false);

  const stateQuery = useClusterState();
  const metricsQuery = useMetrics();
  const shardsQuery = useDoShards();
  const hist = useMetricsHistory();

  const apps = useMemo(
    () => buildApps(stateQuery.data?.state, shardsQuery.data, { showInternal }),
    [stateQuery.data, shardsQuery.data, showInternal],
  );
  const allGroups = useMemo(() => buildAppGroups(apps), [apps]);
  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allGroups;
    return allGroups.filter(
      (g) =>
        g.name.toLowerCase().includes(q) ||
        g.envs.some(
          (e) =>
            (e.envName ?? '').toLowerCase().includes(q) ||
            e.services.some((s) => s.name.toLowerCase().includes(q)) ||
            e.workers.some((w) => w.name.toLowerCase().includes(q)),
        ),
    );
  }, [allGroups, query]);

  const actions = useMemo(
    () => (
      <>
        <input
          type="text"
          className="search-input"
          placeholder="Filter apps, services, workers…"
          value={query}
          onChange={(e) => {
            const val = e.target.value;
            void navigate({
              to: '/apps',
              search: (prev) => ({ ...prev, q: val || undefined }),
              replace: true,
            });
          }}
        />
        <button
          type="button"
          className="btn"
          onClick={() => {
            void navigate({
              to: '/apps',
              search: (prev) => ({ ...prev, internal: showInternal ? undefined : true }),
              replace: true,
            });
          }}
        >
          {showInternal ? 'Hide Internal Apps' : 'Show Internal Apps'}
        </button>
        <button type="button" className="btn" onClick={() => setDeployOpen(true)}>
          + Deploy Service
        </button>
        <button type="button" className="btn btn-ink" onClick={() => setDbOpen(true)}>
          + New Database
        </button>
      </>
    ),
    [navigate, query, showInternal],
  );
  useTopbar('Apps', actions);

  const healthyGroups = allGroups.filter((g) =>
    g.envs.every((a) => !a.service || a.healthyAllocs >= a.targetReplicas),
  ).length;
  const totalWfs = apps.reduce((acc, a) => acc + a.workflows.length, 0);
  const totalSched = apps.reduce((acc, a) => acc + a.schedules.length, 0);
  const dbs = stateQuery.data?.state.databases ?? {};
  const totalDbs = Object.keys(dbs).length;
  const totalBr = Object.values(dbs).reduce(
    (acc, d) => acc + Object.keys(d.branches ?? {}).length,
    0,
  );
  const totalDos = allDoObjects(shardsQuery.data).length;

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Apps Healthy"
          delta="routes ok"
          deltaTone="ok"
          value={`${healthyGroups} / ${allGroups.length}`}
          series={hist.hostLoad}
          stroke="#157a3c"
          sub={`host load ${(metricsQuery.data?.host.load_avg[0] ?? 0).toFixed(2)}`}
        />
        <StatCard
          label="Workflows & Crons"
          delta=":7233"
          value={`${totalWfs} / ${totalSched}`}
          series={hist.wfCount}
          stroke="#157a3c"
          sub={`${totalWfs} runs · ${totalSched} UTC schedules`}
        />
        <StatCard
          label="Postgres"
          delta=":5433"
          value={`${totalDbs} DB · ${totalBr} br`}
          series={hist.dbBranches}
          stroke="#1b4fd8"
          sub="S3-backed copy-on-write"
        />
        <StatCard
          label="Durable Objects"
          delta="RF=3"
          value={totalDos}
          series={hist.doCount}
          stroke="#6d3eb5"
          sub={`across ${shardsQuery.data?.length ?? 0} storage shards`}
        />
      </div>

      <div className="section-title">
        <span>Your Apps</span>
        <span>click an app or environment pill to inspect metrics, topology, databases, and objects</span>
      </div>

      {groups.length === 0 ? (
        <EmptyState>
          {query
            ? `No apps match "${query}".`
            : 'No apps deployed yet. Deploy a service or point a Temporal SDK at 127.0.0.1:7233.'}
        </EmptyState>
      ) : (
        <div className="app-list">
          {groups.map((g) => {
            const primary = g.envs[0];
            const ok = g.envs.every((a) => !a.service || a.healthyAllocs >= a.targetReplicas);
            const totalHealthy = g.envs.reduce((x, a) => x + a.healthyAllocs, 0);
            const totalTarget = g.envs.reduce((x, a) => x + a.targetReplicas, 0);
            const svcCount = g.envs.reduce((x, a) => x + a.services.length, 0);
            const workerCount = g.envs.reduce((x, a) => x + a.workers.length, 0);
            const allDos = g.envs.flatMap((a) => a.dos);
            const allDbs = [
              ...new Map(g.envs.flatMap((a) => a.dbs).map((d) => [d.spec.name, d])).values(),
            ];
            const brCnt = allDbs.reduce((x, d) => x + Object.keys(d.branches ?? {}).length, 0);
            const classes = [...new Set(allDos.map((o) => o.cls).filter(Boolean))];
            const allWfs = g.envs.reduce((x, a) => x + a.workflows.length, 0);
            const allScheds = g.envs.reduce((x, a) => x + a.schedules.length, 0);
            const url = primary.routes[0]?.host
              ? `https://${primary.routes[0].host}`
              : 'internal only';
            const gen = primary.service
              ? `gen ${primary.service.generation}`
              : primary.worker
                ? `gen ${primary.worker.generation}`
                : '—';

            return (
              <div
                key={g.name}
                className="app-card"
                onClick={() => void navigate({ to: '/apps/$appId', params: { appId: primary.id } })}
              >
                <div className="app-top">
                  <div>
                    <div className="app-name-row">
                      <span className="app-name">{g.name}</span>
                      <Badge tone={ok ? 'ok' : 'bad'}>{ok ? 'LIVE' : 'DEGRADED'}</Badge>
                      {g.grouped && (
                        <Badge>
                          {g.envs.length} {g.envs.length === 1 ? 'ENV' : 'ENVS'}
                        </Badge>
                      )}
                      {g.internal && <Badge>INTERNAL</Badge>}
                    </div>
                    <div className="app-url">
                      {g.internal ? primary.nativeDesc || 'built-in system worker' : url}
                    </div>
                    {g.grouped && (
                      <div className="env-pills">
                        {g.envs.map((e) => {
                          const eOk = !e.service || e.healthyAllocs >= e.targetReplicas;
                          const comps = [
                            ...e.services.map((s) =>
                              shortComponentLabel(s.name, e.groupName, e.envName),
                            ),
                            ...e.workers.map((w) =>
                              shortComponentLabel(w.name, e.groupName, e.envName),
                            ),
                          ];
                          return (
                            <span
                              key={e.id}
                              className="env-pill"
                              onClick={(ev) => {
                                ev.stopPropagation();
                                void navigate({ to: '/apps/$appId', params: { appId: e.id } });
                              }}
                            >
                              <span className={`dot ${eOk ? 'dot-ok' : 'dot-bad'}`} />
                              <strong>{e.envName || 'default'}</strong>
                              <span className="mut">{comps.join(' · ') || 'env'}</span>
                            </span>
                          );
                        })}
                      </div>
                    )}
                  </div>
                  <div className="app-right">
                    <div>
                      Release <strong>{g.internal ? 'built-in' : gen}</strong>
                    </div>
                    <div>{svcCount + workerCount + allDbs.length || 1} components</div>
                  </div>
                </div>

                <div className="app-parts">
                  <div>
                    <div className="part-k">
                      {svcCount ? 'Web Services' : g.internal ? 'Native Worker' : 'Workers'}
                    </div>
                    <div className="part-v">
                      {svcCount
                        ? `${totalHealthy} / ${totalTarget} healthy`
                        : workerCount
                          ? `${workerCount} worker${workerCount === 1 ? '' : 's'}`
                          : g.internal
                            ? 'built-in'
                            : '—'}
                    </div>
                    <div className="part-s">
                      {workerCount && svcCount
                        ? `+ ${workerCount} worker${workerCount === 1 ? '' : 's'}`
                        : primary.service
                          ? `${primary.service.spec.resources.memory_mb} MiB cgroups`
                          : primary.worker
                            ? `${(primary.worker.spec.do_classes ?? []).length} DO classes`
                            : g.internal
                              ? primary.nativeDesc || 'compiled into alakir'
                              : 'no compute'}
                    </div>
                  </div>
                  <div>
                    <div className="part-k">Workflows &amp; Crons</div>
                    <div className="part-v">
                      {allScheds} schedules · {allWfs} runs
                    </div>
                    <div className="part-s">
                      {primary.taskQueues.length ? `queue: ${g.name}` : 'Temporal :7233 ready'}
                    </div>
                  </div>
                  <div>
                    <div className="part-k">Postgres Database</div>
                    <div className="part-v">
                      {allDbs.length ? `${allDbs[0].spec.name} (${brCnt} br)` : '—'}
                    </div>
                    <div className="part-s">
                      {allDbs.length ? 'S3 copy-on-write' : 'none bound'}
                    </div>
                  </div>
                  <div>
                    <div className="part-k">Durable Objects</div>
                    <div className="part-v">{allDos.length} objects</div>
                    <div className="part-s">
                      {classes.length ? classes.slice(0, 3).join(', ') : 'none yet'}
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
      {deployOpen && <DeployServiceModal onClose={() => setDeployOpen(false)} />}
      {dbOpen && <CreateDbModal onClose={() => setDbOpen(false)} />}
    </>
  );
}
