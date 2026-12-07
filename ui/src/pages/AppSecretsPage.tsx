import { useMemo, useState } from 'react';
import { useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import { useClusterState } from '../api/queries';
import { shortComponentLabel } from '../lib/apps';
import { SetSecretModal } from '../components/ActionModals';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, EmptyState, Panel, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

export function AppSecretsPage() {
  const { appId } = useParams({ from: '/apps/$appId/secrets' });
  const search = useSearch({ from: '/apps/$appId/secrets' });
  const navigate = useNavigate({ from: '/apps/$appId/secrets' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const stateQuery = useClusterState();
  const { app, isLoading } = useResolvedApp(appId);
  const [modalSecret, setModalSecret] = useState<string | null>(null);

  const crumb = useMemo(
    () => <AppCrumb app={app} appId={appId} tail="Secrets & Env" />,
    [app, appId],
  );
  const actions = useMemo(
    () => (
      <button type="button" className="btn btn-ink" onClick={() => setModalSecret('')}>
        + Set Secret
      </button>
    ),
    [],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }

  const delSecret = async (name: string) => {
    if (!window.confirm(`Delete secret ${name}?`)) return;
    try {
      const enc = name.split('/').map(encodeURIComponent).join('/');
      await apiFetch('DELETE', `/v1/secrets/${enc}`);
      toast(`Deleted secret ${name}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const multiComp = app.services.length + app.workers.length > 1;
  const envRows: Array<{ comp: string; k: string; v: string }> = [];
  for (const s of app.services) {
    const comp = shortComponentLabel(s.name, app.groupName, app.envName);
    for (const [k, v] of Object.entries(s.spec.env ?? {})) envRows.push({ comp, k, v });
  }
  for (const w of app.workers) {
    const comp = shortComponentLabel(w.name, app.groupName, app.envName);
    for (const [k, v] of Object.entries(w.spec.env ?? {})) envRows.push({ comp, k, v });
  }

  const q = (search.q ?? '').trim().toLowerCase();
  const filteredEnv = envRows.filter(
    (r) => !q || r.k.toLowerCase().includes(q) || r.v.toLowerCase().includes(q),
  );
  const secretsMap = stateQuery.data?.state.secrets ?? {};
  const secrets = Object.entries(secretsMap)
    .filter(([name]) => !q || name.toLowerCase().includes(q))
    .sort(([a], [b]) => a.localeCompare(b));

  return (
    <>
      <Panel
        title="Auto-Wired by Alakir"
        meta={`injected automatically into ${app.name} instances`}
        actions={
          <input
            type="text"
            className="search-input"
            placeholder="Filter env vars & secrets…"
            value={search.q ?? ''}
            onChange={(e) => {
              const val = e.target.value;
              void navigate({
                search: (prev) => ({ ...prev, q: val || undefined }),
                replace: true,
              });
            }}
          />
        }
      >
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Variable</th>
                <th>Value</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {app.dbs.map((d) => (
                <tr key={d.spec.name}>
                  <td className="mono">
                    <strong>DATABASE_URL</strong>
                  </td>
                  <td className="mono mut">
                    postgresql://postgres:••••@127.0.0.1:5433/{d.spec.name}
                  </td>
                  <td>
                    <Badge tone="run">AUTO · Postgres</Badge>
                  </td>
                </tr>
              ))}
              <tr>
                <td className="mono">
                  <strong>TEMPORAL_HOSTPORT</strong>
                </td>
                <td className="mono">127.0.0.1:7233</td>
                <td>
                  <Badge tone="run">AUTO · Temporal</Badge>
                </td>
              </tr>
              <tr>
                <td className="mono">
                  <strong>TEMPORAL_NAMESPACE</strong>
                </td>
                <td className="mono">{app.groupName}</td>
                <td>
                  <Badge tone="run">AUTO · Temporal</Badge>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="grid-2">
        <Panel title="Workload Env Vars" meta={`${filteredEnv.length} defined`}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  {multiComp && <th>Component</th>}
                  <th>Key</th>
                  <th>Value</th>
                </tr>
              </thead>
              <tbody>
                {filteredEnv.length === 0 ? (
                  <tr>
                    <td colSpan={multiComp ? 3 : 2} className="mut">
                      No custom env vars.
                    </td>
                  </tr>
                ) : (
                  filteredEnv.map((r, i) => (
                    <tr key={`${r.comp}-${r.k}-${i}`}>
                      {multiComp && <td className="mono mut">{r.comp}</td>}
                      <td className="mono">
                        <strong>{r.k}</strong>
                      </td>
                      <td className="mono">{r.v}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel
          title="Cluster Encrypted Secrets"
          meta={`${secrets.length} secrets`}
          actions={
            <button type="button" className="btn btn-xs btn-ink" onClick={() => setModalSecret('')}>
              + Set Secret
            </button>
          }
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Secret</th>
                  <th>Version</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {secrets.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="mut">
                      No secrets configured.
                    </td>
                  </tr>
                ) : (
                  secrets.map(([name, entry]) => {
                    const selected = search.secret === name;
                    return (
                      <tr
                        key={name}
                        className={`clickable${selected ? ' selected-row' : ''}`}
                        onClick={() =>
                          void navigate({
                            search: (prev) => ({ ...prev, secret: selected ? undefined : name }),
                            replace: true,
                          })
                        }
                      >
                        <td className="mono">
                          <strong>{name}</strong>
                        </td>
                        <td className="num">v{entry.version}</td>
                        <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="btn btn-xs"
                            style={{ marginRight: 6 }}
                            onClick={() => setModalSecret(name)}
                          >
                            Rotate
                          </button>
                          <button
                            type="button"
                            className="btn btn-xs btn-danger"
                            onClick={() => void delSecret(name)}
                          >
                            Delete
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {modalSecret !== null && (
        <SetSecretModal defaultName={modalSecret} onClose={() => setModalSecret(null)} />
      )}
    </>
  );
}
