import { useMemo, useState } from 'react';
import { useNavigate, useParams } from '@tanstack/react-router';
import { shortComponentLabel } from '../lib/apps';
import { fmtAllocDesired, fmtBytes } from '../lib/format';
import { useMetricsHistory } from '../lib/metricsHistory';
import { DeployServiceModal } from '../components/ActionModals';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, EmptyState, Panel, StatCard } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

function sumSeries(
  histMap: Record<string, number[]>,
  serviceNames: string[],
  fallbackKey: string,
): number[] {
  if (serviceNames.length === 0) return histMap[fallbackKey] ?? [0, 0];
  if (serviceNames.length === 1) return histMap[serviceNames[0]] ?? [0, 0];
  const all = serviceNames.map((n) => histMap[n] ?? [0, 0]);
  const len = Math.max(2, ...all.map((s) => s.length));
  return Array.from({ length: len }, (_, i) =>
    all.reduce((acc, s) => acc + (s[s.length - len + i] ?? 0), 0),
  );
}

export function AppOverviewPage() {
  const { appId } = useParams({ from: '/apps/$appId' });
  const navigate = useNavigate();
  const { app, isLoading } = useResolvedApp(appId);
  const hist = useMetricsHistory();
  const [deployOpen, setDeployOpen] = useState(false);

  const crumb = useMemo(
    () => <AppCrumb app={app} appId={appId} sub={app?.routes[0]?.host} />,
    [app, appId],
  );
  const actions = useMemo(
    () => (
      <>
        {app?.service && (
          <button
            type="button"
            className="btn"
            onClick={() => void navigate({ to: '/apps/$appId/logs', params: { appId } })}
          >
            Search Logs
          </button>
        )}
        <button type="button" className="btn btn-ink" onClick={() => setDeployOpen(true)}>
          Deploy
        </button>
      </>
    ),
    [app?.service, appId, navigate],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return (
      <EmptyState>
        {isLoading ? 'Loading app state…' : `App "${appId}" not found in cluster state.`}
      </EmptyState>
    );
  }

  const svcNames = app.services.map((s) => s.name);
  const memSeries = sumSeries(hist.svcMem, svcNames, app.name);
  const cpuSeries = sumSeries(hist.svcCpu, svcNames, app.name);
  const curMem = memSeries[memSeries.length - 1] ?? 0;
  const curCpu = cpuSeries[cpuSeries.length - 1] ?? 0;
  const memLim = app.services.reduce(
    (acc, s) => acc + s.spec.resources.memory_mb * Math.max(1, s.spec.replicas || 1),
    0,
  );
  const cpuLim = app.services.reduce(
    (acc, s) => acc + (s.spec.resources.cpu_millicores / 1000) * Math.max(1, s.spec.replicas || 1),
    0,
  );
  const brCnt = app.dbs.reduce((x, d) => x + Object.keys(d.branches ?? {}).length, 0);
  const alarms = app.dos.reduce((x, o) => x + (o.alarms_len || 0), 0);
  const host = app.routes[0]?.host || `${app.groupName}.alakir.local`;
  const classes = [...new Set(app.dos.map((o) => o.cls).filter(Boolean))];

  const degradedServices = app.services
    .map((s) => {
      const sAllocs = app.allocs.filter((x) => x.service === s.name);
      const healthy = sAllocs.filter(
        (x) => fmtAllocDesired(x.desired) === 'Run' && x.observed === 'Healthy',
      ).length;
      return { svc: s, healthy, target: s.spec.replicas || 0 };
    })
    .filter((x) => x.healthy < x.target);

  return (
    <>
      <div className="spark-grid-5">
        <StatCard
          label="Instances"
          delta={app.service ? `gen ${app.service.generation}` : 'worker'}
          deltaTone="ok"
          value={
            app.service
              ? `${app.healthyAllocs} / ${app.targetReplicas}`
              : app.worker
                ? app.worker.spec.runtime === 'js'
                  ? 'JS'
                  : 'Wasm'
                : '—'
          }
          series={cpuSeries.map(() => app.healthyAllocs)}
          stroke="#157a3c"
          sub={app.service ? 'systemd + cgroups' : 'DO runtime'}
          onClick={() => void navigate({ to: '/apps/$appId/deploys', params: { appId } })}
        />
        <StatCard
          label="CPU (Total)"
          delta={`${app.allocs.length} allocs`}
          value={`${curCpu.toFixed(1)}%`}
          series={cpuSeries}
          stroke="#10263a"
          sub={cpuLim ? `limit ${cpuLim.toFixed(1)} vCPU` : 'local node metrics'}
          onClick={() => void navigate({ to: '/apps/$appId/deploys', params: { appId } })}
        />
        <StatCard
          label="Memory (Total)"
          delta="cgroups"
          value={fmtBytes(curMem)}
          series={memSeries}
          stroke="#1b4fd8"
          sub={memLim ? `limit ${memLim} MiB` : 'resident RSS'}
          onClick={() => void navigate({ to: '/apps/$appId/deploys', params: { appId } })}
        />
        <StatCard
          label="Workflows"
          delta={`${app.schedules.length} crons`}
          deltaTone="ok"
          value={app.workflows.length}
          series={hist.wfCount}
          stroke="#157a3c"
          sub={`${app.schedules.length} armed schedules · :7233`}
          onClick={() => void navigate({ to: '/apps/$appId/workflows', params: { appId } })}
        />
        <StatCard
          label="Durable Objects"
          delta={`${alarms} alarms`}
          value={app.dos.length}
          series={hist.doCount}
          stroke="#6d3eb5"
          sub={`${app.workers.length} worker${app.workers.length === 1 ? '' : 's'} · ${classes.length} classes`}
          onClick={() => void navigate({ to: '/apps/$appId/dos', params: { appId } })}
        />
      </div>

      {app.services.length + app.workers.length > 1 && (
        <Panel
          title="Environment Components"
          meta={`${app.services.length} service${app.services.length === 1 ? '' : 's'} · ${app.workers.length} worker${app.workers.length === 1 ? '' : 's'}`}
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Component</th>
                  <th>Route / DO Classes</th>
                  <th className="num">Status</th>
                  <th style={{ textAlign: 'right' }}>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {app.services.map((s) => {
                  const sAllocs = app.allocs.filter((x) => x.service === s.name);
                  const healthy = sAllocs.filter(
                    (x) => fmtAllocDesired(x.desired) === 'Run' && x.observed === 'Healthy',
                  ).length;
                  const routeStr = (s.spec.routes ?? []).map((r) => r.host).join(', ') || 'internal';
                  return (
                    <tr
                      key={s.name}
                      className="clickable"
                      onClick={() =>
                        void navigate({
                          to: '/apps/$appId/deploys',
                          params: { appId },
                          search: { svc: s.name },
                        })
                      }
                    >
                      <td>
                        <Badge tone="ok">SERVICE</Badge>
                      </td>
                      <td className="mono">
                        <strong>{shortComponentLabel(s.name, app.groupName, app.envName)}</strong>{' '}
                        <span className="mut" style={{ fontSize: 11 }}>
                          {s.name}
                        </span>
                      </td>
                      <td className="mono">{routeStr}</td>
                      <td className="num">
                        gen {s.generation} · {healthy}/{s.spec.replicas}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                          Inspect →
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {app.workers.map((w) => {
                  const rt = (w.spec.runtime ?? 'wasm').toUpperCase();
                  const wDos = app.dos.filter((o) => o.worker === w.name).length;
                  const clsStr =
                    (w.spec.do_classes ?? []).map((c) => c.name).join(', ') || 'stateless';
                  return (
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
                      <td>
                        <Badge tone="run">{rt} WORKER</Badge>
                      </td>
                      <td className="mono">
                        <strong>{shortComponentLabel(w.name, app.groupName, app.envName)}</strong>{' '}
                        <span className="mut" style={{ fontSize: 11 }}>
                          {w.name}
                        </span>
                      </td>
                      <td className="mono">{clsStr}</td>
                      <td className="num">
                        gen {w.generation} · {wDos} obj
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                          Objects →
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <Panel title="Connected Resources" meta="click any node to zoom in">
        <div className="topo-wrap">
          <svg
            viewBox="0 0 1060 198"
            style={{ display: 'block', width: '100%', maxWidth: 920, margin: '0 auto', height: 'auto' }}
          >
            <defs>
              <pattern id="svg-stone-app" width="4" height="4" patternUnits="userSpaceOnUse">
                <rect width="4" height="4" fill="#f6f4ee" />
                <rect x="0" y="0" width="1" height="1" fill="#8c8576" fillOpacity="0.46" />
                <rect x="2" y="2" width="1" height="1" fill="#8c8576" fillOpacity="0.46" />
                <rect x="2" y="0" width="1" height="1" fill="#10263a" fillOpacity="0.12" />
                <rect x="0" y="2" width="1" height="1" fill="#10263a" fillOpacity="0.12" />
              </pattern>
              <marker
                id="arr"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5.5"
                markerHeight="5.5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#6c7c8c" />
              </marker>
            </defs>

            <path d="M 244 58 C 296 58, 296 90, 348 90" fill="none" stroke="#6c7c8c" strokeWidth="1.4" markerEnd="url(#arr)" />
            <path d="M 244 138 C 296 138, 296 108, 348 108" fill="none" stroke="#6c7c8c" strokeWidth="1.4" strokeDasharray="4 3" markerEnd="url(#arr)" />
            <path d="M 618 82 C 678 82, 678 34, 738 34" fill="none" stroke="#6c7c8c" strokeWidth="1.4" markerEnd="url(#arr)" />
            <path d="M 618 99 C 678 99, 678 99, 738 99" fill="none" stroke="#6c7c8c" strokeWidth="1.4" markerEnd="url(#arr)" />
            <path d="M 618 116 C 678 116, 678 164, 738 164" fill="none" stroke="#6c7c8c" strokeWidth="1.4" markerEnd="url(#arr)" />

            <rect x="255" y="61" width="82" height="14" rx="2" fill="#fdfcfa" />
            <text x="296" y="71" textAnchor="middle" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">HTTPS TLS</text>
            <rect x="255" y="122" width="82" height="14" rx="2" fill="#fdfcfa" />
            <text x="296" y="132" textAnchor="middle" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">{app.schedules.length} UTC crons</text>
            <rect x="632" y="45" width="94" height="14" rx="2" fill="#fdfcfa" />
            <text x="679" y="55" textAnchor="middle" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">PG :5433</text>
            <rect x="632" y="84" width="94" height="14" rx="2" fill="#fdfcfa" />
            <text x="679" y="94" textAnchor="middle" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">gRPC :7233</text>
            <rect x="632" y="136" width="94" height="14" rx="2" fill="#fdfcfa" />
            <text x="679" y="146" textAnchor="middle" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">DO RPC</text>

            <g className="topo-node" onClick={() => void navigate({ to: '/apps/$appId/deploys', params: { appId } })}>
              <rect className="node-box" x="12" y="30" width="230" height="56" rx="3" fill="#fdfcfa" stroke="#b9b4a6" strokeWidth="1.2" />
              <rect x="12" y="30" width="4" height="56" fill="#157a3c" />
              <text x="26" y="48" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">HTTP ENTRYPOINT · ACME</text>
              <text x="26" y="65" fill="#10263a" fontSize="11.5" fontWeight="700">
                {host.length > 30 ? `${host.slice(0, 29)}…` : host}
              </text>
              <text x="26" y="79" fill="#157a3c" fontFamily="ui-monospace, Menlo, monospace" fontSize="10">
                {app.routes.length ? `${app.routes.length} route(s)` : 'internal mesh'}
              </text>
            </g>

            <g className="topo-node" onClick={() => void navigate({ to: '/apps/$appId/workflows', params: { appId }, search: { cls: 'Schedule' } })}>
              <rect className="node-box" x="12" y="110" width="230" height="56" rx="3" fill="#fdfcfa" stroke="#b9b4a6" strokeWidth="1.2" />
              <rect x="12" y="110" width="4" height="56" fill="#1b4fd8" />
              <text x="26" y="128" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">SCHEDULES · UTC CRON</text>
              <text x="26" y="145" fill="#10263a" fontSize="13" fontWeight="700">{app.schedules.length} Scheduled Workflows</text>
              <text x="26" y="159" fill="#3b4f63" fontFamily="ui-monospace, Menlo, monospace" fontSize="10">durable DO alarms</text>
            </g>

            <g className="topo-node" onClick={() => void navigate({ to: '/apps/$appId/deploys', params: { appId } })}>
              <rect className="node-box" x="350" y="56" width="266" height="86" rx="3" fill="url(#svg-stone-app)" stroke="#10263a" strokeWidth="1.8" />
              <rect x="350" y="56" width="266" height="4" fill="#10263a" />
              <text x="366" y="77" fill="#525a63" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5" fontWeight="600">
                {app.service ? `SYSTEMD · GEN ${app.service.generation}` : app.worker ? `WORKER · GEN ${app.worker.generation}` : 'APP NAMESPACE'}
              </text>
              <text x="366" y="98" fill="#10263a" fontSize="15" fontWeight="700">{app.name}</text>
              <text x="366" y="116" fill="#157a3c" fontFamily="ui-monospace, Menlo, monospace" fontSize="11" fontWeight="700">
                ■ {app.service ? `${app.healthyAllocs}/${app.targetReplicas} healthy` : 'active'}
              </text>
              <text x="366" y="131" fill="#3b4f63" fontFamily="ui-monospace, Menlo, monospace" fontSize="10">
                {curCpu.toFixed(1)}% CPU · {fmtBytes(curMem)}
              </text>
            </g>

            <g className="topo-node" onClick={() => void navigate({ to: '/apps/$appId/databases', params: { appId } })}>
              <rect className="node-box" x="740" y="8" width="308" height="52" rx="3" fill="#fdfcfa" stroke="#b9b4a6" strokeWidth="1.2" />
              <rect x="740" y="8" width="4" height="52" fill="#1b4fd8" />
              <text x="754" y="25" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">POSTGRES · DATABASE_URL</text>
              <text x="754" y="42" fill="#10263a" fontSize="13" fontWeight="700">
                {app.dbs.length ? `${app.dbs[0].spec.name} · ${brCnt} branches` : 'No database bound'}
              </text>
            </g>

            <g className="topo-node" onClick={() => void navigate({ to: '/apps/$appId/workflows', params: { appId } })}>
              <rect className="node-box" x="740" y="73" width="308" height="52" rx="3" fill="#fdfcfa" stroke="#b9b4a6" strokeWidth="1.2" />
              <rect x="740" y="73" width="4" height="52" fill="#157a3c" />
              <text x="754" y="90" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">TEMPORAL · NS: {app.groupName}</text>
              <text x="754" y="107" fill="#10263a" fontSize="13" fontWeight="700">
                {app.workflows.length} runs · {app.schedules.length} crons · {app.taskQueues.length} queues
              </text>
            </g>

            <g className="topo-node" onClick={() => void navigate({ to: '/apps/$appId/dos', params: { appId } })}>
              <rect className="node-box" x="740" y="138" width="308" height="52" rx="3" fill="#fdfcfa" stroke="#b9b4a6" strokeWidth="1.2" />
              <rect x="740" y="138" width="4" height="52" fill="#6d3eb5" />
              <text x="754" y="155" fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">DURABLE OBJECTS · S3</text>
              <text x="754" y="172" fill="#10263a" fontSize="13" fontWeight="700">
                {app.dos.length} objects · {classes.length} classes · {alarms} alarms
              </text>
            </g>
          </svg>
        </div>
      </Panel>

      {degradedServices.length > 0 ? (
        <Panel title="Needs Attention" meta={`${degradedServices.length} item(s)`}>
          {degradedServices.map(({ svc, healthy, target }) => (
            <div
              key={svc.name}
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                padding: '9px 15px',
                borderBottom: '1px solid var(--rule-2)',
                cursor: 'pointer',
              }}
              onClick={() =>
                void navigate({
                  to: '/apps/$appId/deploys',
                  params: { appId },
                  search: { svc: svc.name },
                })
              }
            >
              <div>
                <Badge tone="bad">DEGRADED</Badge>{' '}
                <strong>{shortComponentLabel(svc.name, app.groupName, app.envName)}</strong>: only{' '}
                {healthy}/{target} instances healthy on gen {svc.generation}
              </div>
              <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                Inspect deploys →
              </span>
            </div>
          ))}
        </Panel>
      ) : (
        <Panel title="App Status" actions={<Badge tone="ok">ALL SYSTEMS HEALTHY</Badge>}>
          <div className="panel-body mut">
            All instances, schedules, databases, and Durable Objects for <b>{app.name}</b> are
            operating normally. Click any node above or section in the sidebar to zoom in.
          </div>
        </Panel>
      )}

      {deployOpen && <DeployServiceModal onClose={() => setDeployOpen(false)} />}
    </>
  );
}
