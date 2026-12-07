import { useMemo, useState } from 'react';
import { useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import { useMetrics } from '../api/queries';
import { shortComponentLabel } from '../lib/apps';
import { fmtAllocDesired, fmtAllocObserved, fmtBytes } from '../lib/format';
import { useMetricsHistory } from '../lib/metricsHistory';
import { DeployServiceModal } from '../components/ActionModals';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, CodeBlock, EmptyState, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

export function AppDeploysPage() {
  const { appId } = useParams({ from: '/apps/$appId/deploys' });
  const search = useSearch({ from: '/apps/$appId/deploys' });
  const navigate = useNavigate({ from: '/apps/$appId/deploys' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const { app, isLoading } = useResolvedApp(appId);
  const metricsQuery = useMetrics();
  const hist = useMetricsHistory();
  const [filter, setFilter] = useState('');
  const [deployOpen, setDeployOpen] = useState(false);

  const activeSvc = useMemo(() => {
    if (!app || app.services.length === 0) return null;
    if (search.svc) {
      const found = app.services.find((s) => s.name === search.svc);
      if (found) return found;
    }
    return app.services[0];
  }, [app, search.svc]);

  const rollbackSvc = async (name: string, targetGen?: number) => {
    try {
      await apiFetch('POST', '/v1/rollback', {
        name,
        target_generation: targetGen ?? null,
      });
      toast(`Rolled back ${name}${targetGen ? ` to gen ${targetGen}` : ''}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const deleteSvc = async (name: string) => {
    if (!window.confirm(`Delete service ${name}?`)) return;
    try {
      await apiFetch('DELETE', `/v1/services/${encodeURIComponent(name)}`);
      toast(`Deleted ${name}`);
      void qc.invalidateQueries();
      void navigate({ to: '/apps' });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const crumb = useMemo(() => <AppCrumb app={app} appId={appId} tail="Deployments" />, [app, appId]);
  const actions = useMemo(
    () => (
      <>
        {activeSvc && (
          <>
            <button
              type="button"
              className="btn"
              onClick={() =>
                void navigate({
                  to: '/apps/$appId/logs',
                  params: { appId },
                  search: { svc: activeSvc.name },
                })
              }
            >
              Search Logs
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => void rollbackSvc(activeSvc.name)}
            >
              Rollback
              {app && app.services.length > 1
                ? ` ${shortComponentLabel(activeSvc.name, app.groupName, app.envName)}`
                : ''}
            </button>
          </>
        )}
        <button type="button" className="btn btn-ink" onClick={() => setDeployOpen(true)}>
          New Deploy
        </button>
      </>
    ),
    [activeSvc, app, appId, navigate],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }

  const svcKey = activeSvc?.name ?? app.name;
  const memSeries = hist.svcMem[svcKey] ?? [0, 0];
  const cpuSeries = hist.svcCpu[svcKey] ?? [0, 0];
  const releases = activeSvc
    ? [
        { generation: activeSvc.generation, spec: activeSvc.spec, live: true },
        ...[...activeSvc.history]
          .sort((a, b) => b.generation - a.generation)
          .map((r) => ({ ...r, live: false })),
      ]
    : [];
  const filteredReleases = releases.filter(
    (r) =>
      !filter.trim() ||
      `gen ${r.generation} ${r.spec.store_path} ${r.spec.bundle_digest ?? ''}`
        .toLowerCase()
        .includes(filter.trim().toLowerCase()),
  );
  const selectedRelease = search.gen ? releases.find((r) => r.generation === search.gen) : null;

  const svcAllocs = activeSvc ? app.allocs.filter((al) => al.service === activeSvc.name) : [];
  const svcHealthy = svcAllocs.filter(
    (x) => fmtAllocDesired(x.desired) === 'Run' && x.observed === 'Healthy',
  ).length;
  const svcTarget = activeSvc?.spec.replicas ?? 0;

  return (
    <>
      {app.services.length > 1 && (
        <div className="tabs">
          {app.services.map((s) => (
            <button
              key={s.name}
              type="button"
              className={`tab${activeSvc?.name === s.name ? ' active' : ''}`}
              onClick={() =>
                void navigate({
                  search: (prev) => ({ ...prev, svc: s.name, gen: undefined }),
                  replace: true,
                })
              }
            >
              {shortComponentLabel(s.name, app.groupName, app.envName)}
              <span className="cnt">gen {s.generation}</span>
            </button>
          ))}
        </div>
      )}

      <div className="spark-grid-4">
        <StatCard
          label="Active Release"
          delta={activeSvc ? 'LIVE' : '—'}
          deltaTone={activeSvc ? 'ok' : undefined}
          value={
            activeSvc
              ? `gen ${activeSvc.generation}`
              : app.worker
                ? `worker gen ${app.worker.generation}`
                : '—'
          }
          sub={`${releases.length} total generations`}
        />
        <StatCard
          label="Running Instances"
          delta="cgroups"
          value={activeSvc ? `${svcHealthy} / ${svcTarget}` : '—'}
          sub={
            activeSvc
              ? `${activeSvc.spec.resources.memory_mb} MiB · ${activeSvc.spec.resources.cpu_millicores}m CPU`
              : '—'
          }
        />
        <StatCard
          label="Cluster CPU"
          delta="live"
          value={`${(cpuSeries[cpuSeries.length - 1] ?? 0).toFixed(1)}%`}
          series={cpuSeries}
          stroke="#10263a"
        />
        <StatCard
          label="Cluster Memory"
          delta="live"
          value={fmtBytes(memSeries[memSeries.length - 1] ?? 0)}
          series={memSeries}
          stroke="#1b4fd8"
        />
      </div>

      {activeSvc && (
        <Panel
          title={`Running Instances · ${activeSvc.name}`}
          actions={
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                void navigate({
                  to: '/apps/$appId/logs',
                  params: { appId },
                  search: { svc: activeSvc.name, alloc: 'all' },
                })
              }
            >
              Search logs across all instances →
            </button>
          }
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Instance</th>
                  <th>Host</th>
                  <th>Release</th>
                  <th>Memory</th>
                  <th>CPU</th>
                  <th>Health</th>
                  <th style={{ textAlign: 'right' }}>Logs</th>
                </tr>
              </thead>
              <tbody>
                {svcAllocs.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="mut">
                      No running allocations.
                    </td>
                  </tr>
                ) : (
                  svcAllocs.map((al) => {
                    const m = metricsQuery.data?.allocs?.[al.id];
                    const cpu = hist.allocCpuPct[String(al.id)];
                    const obs = fmtAllocObserved(al.observed);
                    return (
                      <tr
                        key={al.id}
                        className="clickable"
                        onClick={() =>
                          void navigate({
                            to: '/apps/$appId/logs',
                            params: { appId },
                            search: { svc: al.service, alloc: String(al.id) },
                          })
                        }
                      >
                        <td className="mono">
                          <strong>alloc-{al.id}</strong>
                        </td>
                        <td className="mono">node-{al.node_id}</td>
                        <td className="num">gen {al.generation}</td>
                        <td className="num">{m ? fmtBytes(m.memory_bytes) : '—'}</td>
                        <td className="num">{cpu !== undefined ? `${cpu.toFixed(1)}%` : '—'}</td>
                        <td>
                          <Badge
                            tone={
                              al.observed === 'Healthy'
                                ? 'ok'
                                : al.observed === 'Starting'
                                  ? 'run'
                                  : 'bad'
                            }
                          >
                            {obs}
                          </Badge>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                            Search logs →
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder="Filter releases by generation, Nix path, or CAS digest…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
          <div className="toolbar-right">
            {activeSvc && (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={() => void deleteSvc(activeSvc.name)}
              >
                Delete Service
              </button>
            )}
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Release</th>
                <th>Artifact (Nix Store / CAS Bundle)</th>
                <th>Replicas</th>
                <th>Status</th>
                <th style={{ textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredReleases.length === 0 ? (
                <tr>
                  <td colSpan={5} className="mut">
                    No service releases for this environment.
                  </td>
                </tr>
              ) : (
                filteredReleases.map((r) => {
                  const selected = search.gen === r.generation;
                  return (
                    <tr
                      key={r.generation}
                      className={`clickable${selected ? ' selected-row' : ''}`}
                      onClick={() =>
                        void navigate({
                          search: (prev) => ({
                            ...prev,
                            gen: selected ? undefined : r.generation,
                          }),
                          replace: true,
                        })
                      }
                    >
                      <td className="mono">
                        <strong>gen {r.generation}</strong>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {r.spec.store_path || r.spec.bundle_digest || '—'}
                      </td>
                      <td className="num">{r.spec.replicas}</td>
                      <td>
                        <Badge tone={r.live ? 'ok' : 'mut'}>{r.live ? 'LIVE' : 'PREV'}</Badge>
                      </td>
                      <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                        {r.live ? (
                          <span className="mut mono">—</span>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => activeSvc && void rollbackSvc(activeSvc.name, r.generation)}
                          >
                            Rollback
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      {selectedRelease && (
        <Panel
          title={`Release Spec · gen ${selectedRelease.generation}`}
          meta={selectedRelease.live ? 'LIVE' : 'HISTORICAL'}
          actions={
            <button
              type="button"
              className="btn btn-xs"
              onClick={() =>
                void navigate({ search: (prev) => ({ ...prev, gen: undefined }), replace: true })
              }
            >
              Close
            </button>
          }
        >
          <div className="panel-body">
            <CodeBlock>{JSON.stringify(selectedRelease.spec, null, 2)}</CodeBlock>
          </div>
        </Panel>
      )}

      {app.workers.length > 0 && (
        <Panel
          title="Deployed Workers"
          meta={`${app.workers.length} worker${app.workers.length === 1 ? '' : 's'}`}
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Worker</th>
                  <th>Runtime</th>
                  <th>Release</th>
                  <th>DO Classes</th>
                  <th>CAS Digest</th>
                </tr>
              </thead>
              <tbody>
                {app.workers.map((w) => (
                  <tr
                    key={w.name}
                    className="clickable"
                    onClick={() =>
                      void navigate({
                        to: '/apps/$appId/dos',
                        params: { appId },
                        search: { worker: w.name },
                      })
                    }
                  >
                    <td className="mono">
                      <strong>{shortComponentLabel(w.name, app.groupName, app.envName)}</strong>{' '}
                      <span className="mut" style={{ fontSize: 11 }}>
                        {w.name}
                      </span>
                    </td>
                    <td>
                      <Badge tone="run">{(w.spec.runtime ?? 'wasm').toUpperCase()}</Badge>
                    </td>
                    <td className="mono">gen {w.generation}</td>
                    <td className="mono">
                      {(w.spec.do_classes ?? []).map((c) => c.name).join(', ') || '—'}
                    </td>
                    <td className="mono mut" style={{ fontSize: 11 }}>
                      {(w.spec.wasm_digest ?? '').slice(0, 24)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {deployOpen && <DeployServiceModal onClose={() => setDeployOpen(false)} />}
    </>
  );
}
