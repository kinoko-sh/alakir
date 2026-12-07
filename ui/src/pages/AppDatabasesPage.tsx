import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type { DatabaseUrlResponse, QueryResult } from '../api/generated';
import { useClusterState } from '../api/queries';
import { useMetricsHistory } from '../lib/metricsHistory';
import { CreateBranchModal, CreateDbModal } from '../components/ActionModals';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, EmptyState, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const DEFAULT_SQL =
  "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' LIMIT 20;";

export function AppDatabasesPage() {
  const { appId } = useParams({ from: '/apps/$appId/databases' });
  const search = useSearch({ from: '/apps/$appId/databases' });
  const navigate = useNavigate({ from: '/apps/$appId/databases' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const { app, isLoading } = useResolvedApp(appId);
  const hist = useMetricsHistory();

  const [statusFilter, setStatusFilter] = useState<'ALL' | 'ACTIVE' | 'IDLE'>('ALL');
  const [branchModalDb, setBranchModalDb] = useState<string | null>(null);
  const [createDbOpen, setCreateDbOpen] = useState(false);

  const crumb = useMemo(() => <AppCrumb app={app} appId={appId} tail="Databases" />, [app, appId]);
  const actions = useMemo(
    () =>
      app?.dbs.length ? (
        <button
          type="button"
          className="btn btn-ink"
          onClick={() => setBranchModalDb(app.dbs[0].spec.name)}
        >
          + New Branch
        </button>
      ) : (
        <button type="button" className="btn btn-ink" onClick={() => setCreateDbOpen(true)}>
          + Create Database
        </button>
      ),
    [app],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }

  const rows = app.dbs
    .flatMap((db) => Object.values(db.branches ?? {}).map((br) => ({ db: db.spec.name, ...br })))
    .sort((a, b) => {
      if (a.name === 'main' && b.name !== 'main') return -1;
      if (b.name === 'main' && a.name !== 'main') return 1;
      return (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0) || a.name.localeCompare(b.name);
    });
  const activeCnt = rows.filter((r) => r.compute_state === 'Active').length;
  const q = (search.q ?? '').trim().toLowerCase();
  const filtered = rows.filter(
    (r) =>
      (statusFilter === 'ALL' ||
        (statusFilter === 'ACTIVE' && r.compute_state === 'Active') ||
        (statusFilter === 'IDLE' && r.compute_state !== 'Active')) &&
      (!q || r.name.toLowerCase().includes(q) || r.db.toLowerCase().includes(q)),
  );

  const delBranch = async (db: string, br: string) => {
    if (!window.confirm(`Delete branch ${db}/${br}?`)) return;
    try {
      await apiFetch(
        'DELETE',
        `/v1/databases/${encodeURIComponent(db)}/branches/${encodeURIComponent(br)}`,
      );
      toast(`Deleted ${db}/${br}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Databases" delta=":5433" deltaTone="ok" value={app.dbs.length} sub="Postgres wire compatible" />
        <StatCard
          label="Branches"
          delta={`${activeCnt} active`}
          value={rows.length}
          series={hist.dbBranches}
          stroke="#1b4fd8"
          sub="instant copy-on-write on S3"
        />
        <StatCard
          label="Max Committed LSN"
          delta="WAL"
          value={rows.reduce((m, r) => Math.max(m, r.committed_lsn ?? 0), 0)}
          sub="Multi-Raft Safekeepers"
        />
        <StatCard
          label="Storage Engine"
          delta="S3"
          deltaTone="ok"
          value={app.dbs.length ? 'Mini-Neon' : '—'}
          sub="zero idle compute cost"
        />
      </div>

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder={`Search ${rows.length} branches…`}
              value={search.q ?? ''}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, q: val || undefined }),
                  replace: true,
                });
              }}
            />
            <div className="filter-pills">
              {(['ALL', 'ACTIVE', 'IDLE'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  className={`fpill${statusFilter === st ? ' active' : ''}`}
                  onClick={() => setStatusFilter(st)}
                >
                  {st === 'ALL' ? 'All' : st === 'ACTIVE' ? 'Active' : 'Hibernated'}
                  <span className="n">
                    {st === 'ALL' ? rows.length : st === 'ACTIVE' ? activeCnt : rows.length - activeCnt}
                  </span>
                </button>
              ))}
            </div>
          </div>
          <div className="toolbar-right">
            {app.dbs.length > 0 ? (
              <button
                type="button"
                className="btn btn-sm btn-ink"
                onClick={() => setBranchModalDb(app.dbs[0].spec.name)}
              >
                + New Branch
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-sm btn-ink"
                onClick={() => setCreateDbOpen(true)}
              >
                + Create Database
              </button>
            )}
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Database / Branch</th>
                <th>Parent</th>
                <th>State</th>
                <th>LSN (WAL / S3)</th>
                <th>Compute</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut">
                    No Postgres branches for this app.
                  </td>
                </tr>
              ) : (
                filtered.map((r) => (
                  <tr
                    key={`${r.db}/${r.name}`}
                    className="clickable"
                    onClick={() =>
                      void navigate({
                        to: '/apps/$appId/databases/$dbName',
                        params: { appId, dbName: r.db },
                        search: { branch: r.name, tab: 'sql' },
                      })
                    }
                  >
                    <td className="mono">
                      <strong>{r.name}</strong> <span className="mut">/ {r.db}</span>
                    </td>
                    <td className="mono">
                      {r.parent ? `${r.parent} @ ${r.fork_lsn ?? 0}` : '—'}
                    </td>
                    <td>
                      <Badge tone={r.compute_state === 'Active' ? 'ok' : 'mut'}>
                        {r.compute_state ?? 'Idle'}
                      </Badge>
                    </td>
                    <td className="num">
                      {r.committed_lsn ?? 0} / {r.disk_consistent_lsn ?? 0}
                    </td>
                    <td className="mono">
                      {r.active_compute ? `node-${r.active_compute}` : 'idle'}
                    </td>
                    <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="btn btn-xs"
                        style={{ marginRight: 6 }}
                        onClick={() =>
                          void navigate({
                            to: '/apps/$appId/databases/$dbName',
                            params: { appId, dbName: r.db },
                            search: { branch: r.name, tab: 'sql' },
                          })
                        }
                      >
                        SQL →
                      </button>
                      {r.name !== 'main' && (
                        <button
                          type="button"
                          className="btn btn-xs btn-danger"
                          onClick={() => void delBranch(r.db, r.name)}
                        >
                          Delete
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      {branchModalDb && (
        <CreateBranchModal dbName={branchModalDb} onClose={() => setBranchModalDb(null)} />
      )}
      {createDbOpen && (
        <CreateDbModal defaultName={app.groupName} onClose={() => setCreateDbOpen(false)} />
      )}
    </>
  );
}

export function AppDatabaseDetailPage() {
  const { appId, dbName } = useParams({ from: '/apps/$appId/databases/$dbName' });
  const search = useSearch({ from: '/apps/$appId/databases/$dbName' });
  const navigate = useNavigate({ from: '/apps/$appId/databases/$dbName' });
  const qc = useQueryClient();
  const { toast, copy } = useToast();
  const stateQuery = useClusterState();
  const { app } = useResolvedApp(appId);

  const branch = search.branch ?? 'main';
  const tab = search.tab ?? 'sql';

  const [sqlText, setSqlText] = useState(search.sql ?? DEFAULT_SQL);
  const [atLsn, setAtLsn] = useState('');
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [sqlErr, setSqlErr] = useState<string | null>(null);
  const [forkOpen, setForkOpen] = useState(false);

  const copyPsqlUrl = async () => {
    try {
      const r = await apiFetch<DatabaseUrlResponse>(
        'GET',
        `/v1/databases/${encodeURIComponent(dbName)}/url`,
      );
      const url = branch !== 'main' ? r.url.replace(`/${dbName}`, `/${dbName}/${branch}`) : r.url;
      copy(url, 'psql URL');
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const crumb = useMemo(
    () => (
      <AppCrumb
        app={app}
        appId={appId}
        tail={
          <>
            <Link to="/apps/$appId/databases" params={{ appId }}>
              Databases
            </Link>
            <span className="sep">/</span>
            <span>
              {dbName} / {branch}
            </span>
          </>
        }
      />
    ),
    [app, appId, dbName, branch],
  );
  const actions = useMemo(
    () => (
      <>
        <button type="button" className="btn" onClick={() => void copyPsqlUrl()}>
          Copy psql URL
        </button>
        <button type="button" className="btn btn-ink" onClick={() => setForkOpen(true)}>
          Fork Branch
        </button>
      </>
    ),
    [dbName, branch],
  );
  useTopbar(crumb, actions);

  const db = stateQuery.data?.state.databases?.[dbName];
  const br = db?.branches?.[branch];
  const allBranches = Object.values(db?.branches ?? {}).sort((a, b) => {
    if (a.name === 'main' && b.name !== 'main') return -1;
    if (b.name === 'main' && a.name !== 'main') return 1;
    return (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0) || a.name.localeCompare(b.name);
  });

  const branchAct = async (act: 'suspend' | 'wake' | 'compact') => {
    try {
      await apiFetch(
        'POST',
        `/v1/databases/${encodeURIComponent(dbName)}/branches/${encodeURIComponent(branch)}/${act}`,
        {},
      );
      toast(`${branch}: ${act}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const runSql = async () => {
    setRunning(true);
    setSqlErr(null);
    const trimmedLsn = atLsn.trim();
    const queryToRun =
      trimmedLsn && !/\bAT\s+LSN\b/i.test(sqlText)
        ? `${sqlText.trim().replace(/;+$/, '')} AT LSN ${trimmedLsn};`
        : sqlText;
    try {
      const res = await apiFetch<QueryResult>(
        'POST',
        `/v1/databases/${encodeURIComponent(dbName)}/branches/${encodeURIComponent(branch)}/sql`,
        { sql: queryToRun },
      );
      setResult(res);
      void navigate({
        search: (prev) => ({ ...prev, sql: sqlText }),
        replace: true,
      });
    } catch (e) {
      setSqlErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Branch"
          value={branch}
          sub={br?.parent ? `from ${br.parent} @ LSN ${br.fork_lsn ?? 0}` : 'root branch'}
        />
        <StatCard
          label="State"
          value={br?.compute_state ?? '—'}
          sub={br?.active_compute ? `compute on node-${br.active_compute}` : 'hibernated'}
        />
        <StatCard
          label="Committed LSN"
          value={br?.committed_lsn ?? 0}
          sub={`S3 disk LSN ${br?.disk_consistent_lsn ?? 0}`}
        />
        <div className="spark-card">
          <div className="spark-top">
            <span className="spark-lbl">Maintenance</span>
          </div>
          <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => void branchAct(br?.compute_state === 'Active' ? 'suspend' : 'wake')}
            >
              {br?.compute_state === 'Active' ? 'Suspend' : 'Wake'}
            </button>
            <button type="button" className="btn btn-xs" onClick={() => void branchAct('compact')}>
              Compact
            </button>
          </div>
        </div>
      </div>

      <div className="tabs">
        <button
          type="button"
          className={`tab${tab === 'sql' ? ' active' : ''}`}
          onClick={() =>
            void navigate({ search: (prev) => ({ ...prev, tab: 'sql' }), replace: true })
          }
        >
          SQL Console
        </button>
        <button
          type="button"
          className={`tab${tab === 'branches' ? ' active' : ''}`}
          onClick={() =>
            void navigate({ search: (prev) => ({ ...prev, tab: 'branches' }), replace: true })
          }
        >
          Branches <span className="cnt">{allBranches.length}</span>
        </button>
      </div>

      {tab === 'branches' ? (
        <Panel title={`Branches · ${dbName}`} meta={`${allBranches.length} branch(es)`}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Branch</th>
                  <th>Parent</th>
                  <th>State</th>
                  <th>Committed / S3 LSN</th>
                  <th style={{ textAlign: 'right' }}>Open</th>
                </tr>
              </thead>
              <tbody>
                {allBranches.map((b) => (
                  <tr
                    key={b.name}
                    className={`clickable${b.name === branch ? ' selected-row' : ''}`}
                    onClick={() =>
                      void navigate({
                        search: (prev) => ({ ...prev, branch: b.name, tab: 'sql' }),
                        replace: true,
                      })
                    }
                  >
                    <td className="mono">
                      <strong>{b.name}</strong>
                    </td>
                    <td className="mono">{b.parent ? `${b.parent} @ ${b.fork_lsn ?? 0}` : '—'}</td>
                    <td>
                      <Badge tone={b.compute_state === 'Active' ? 'ok' : 'mut'}>
                        {b.compute_state ?? 'Idle'}
                      </Badge>
                    </td>
                    <td className="num">
                      {b.committed_lsn ?? 0} / {b.disk_consistent_lsn ?? 0}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                        SQL →
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <Panel
          title={`SQL Console · ${dbName} / ${branch}`}
          meta="supports AT LSN time-travel"
          actions={
            <select
              value={branch}
              onChange={(e) =>
                void navigate({
                  search: (prev) => ({ ...prev, branch: e.target.value }),
                  replace: true,
                })
              }
            >
              {allBranches.map((b) => (
                <option key={b.name} value={b.name}>
                  branch: {b.name}
                </option>
              ))}
            </select>
          }
        >
          <textarea
            className="sql-editor"
            value={sqlText}
            onChange={(e) => setSqlText(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                void runSql();
              }
            }}
          />
          <div className="toolbar">
            <div className="toolbar-left">
              <span className="mono mut" style={{ fontSize: 11.5 }}>
                AT LSN (optional):
              </span>
              <input
                type="text"
                style={{ width: 95 }}
                placeholder="latest"
                value={atLsn}
                onChange={(e) => setAtLsn(e.target.value)}
              />
              {sqlErr ? (
                <span className="bad mono" style={{ fontSize: 11.5 }}>
                  {sqlErr}
                </span>
              ) : result ? (
                <span className="ok mono" style={{ fontSize: 11.5 }}>
                  {result.command_tag} · {result.rows.length} rows · LSN {result.lsn}
                </span>
              ) : null}
            </div>
            <div className="toolbar-right">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const u = new URL(window.location.href);
                  u.searchParams.set('sql', sqlText);
                  copy(u.toString(), 'SQL deep link');
                }}
              >
                Copy Query Link
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ink"
                disabled={running}
                onClick={() => void runSql()}
              >
                {running ? 'Running…' : 'Run Query (⌘↵)'}
              </button>
            </div>
          </div>

          {result && result.columns.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    {result.columns.map((c, i) => (
                      <th key={`${c}-${i}`}>{c}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {result.rows.map((row, ri) => (
                    <tr key={ri}>
                      {row.map((val, ci) => (
                        <td key={ci} className="mono">
                          {val === null ? <span className="mut">NULL</span> : val}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="panel-body mut mono" style={{ fontSize: 12 }}>
              Click <b>Run Query</b> (or ⌘↵) to query this branch directly.
            </div>
          )}
        </Panel>
      )}

      {forkOpen && (
        <CreateBranchModal
          dbName={dbName}
          defaultParent={branch}
          onClose={() => setForkOpen(false)}
        />
      )}
    </>
  );
}
