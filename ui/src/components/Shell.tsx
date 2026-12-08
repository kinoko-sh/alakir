import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, Outlet, useNavigate, useRouterState } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { edgeLoginUrl, getAuthToken, logoutEdgeSession, setAuthToken } from '../api/client';
import {
  useAlerts,
  useAuthMe,
  useClusterState,
  useCosts,
  useDoShards,
  useMetrics,
  useSandboxes,
} from '../api/queries';
import { buildAppGroups, buildApps } from '../lib/apps';
import { fmtUsd } from '../lib/format';
import { MetricsHistoryProvider } from '../lib/metricsHistory';
import { Badge, BrandLogo, Modal, useToast } from './Primitives';
import { CommandPalette } from './CommandPalette';

interface TopbarSlot {
  crumb: ReactNode;
  actions?: ReactNode;
}

const TopbarContext = createContext<(slot: TopbarSlot) => void>(() => {});

export function useTopbar(crumb: ReactNode, actions?: ReactNode) {
  const setTopbar = useContext(TopbarContext);
  useEffect(() => {
    setTopbar({ crumb, actions });
  }, [setTopbar, crumb, actions]);
}

const INTERNAL_KEY = 'alakir_show_internal';

function readShowInternal(): boolean {
  try {
    return localStorage.getItem(INTERNAL_KEY) === '1';
  } catch {
    return false;
  }
}

export function Shell() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const pathname = useRouterState({ select: (s) => s.location.pathname });

  const stateQuery = useClusterState();
  const metricsQuery = useMetrics();
  const shardsQuery = useDoShards();
  const costsQuery = useCosts();
  const sandboxesQuery = useSandboxes(true, 5000);
  const alertsQuery = useAlerts(true, 10_000);
  const authMeQuery = useAuthMe();
  const me = authMeQuery.data ?? null;

  const [showInternal, setShowInternal] = useState<boolean>(readShowInternal);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [authOpen, setAuthOpen] = useState(false);
  const [cmdkOpen, setCmdkOpen] = useState(false);
  const [sysMenuOpen, setSysMenuOpen] = useState(false);
  const sysMenuRef = useRef<HTMLDivElement>(null);
  const [tokenDraft, setTokenDraft] = useState(getAuthToken);
  const [topbar, setTopbar] = useState<TopbarSlot>({ crumb: 'Apps' });

  useEffect(() => {
    setSysMenuOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!sysMenuOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      if (sysMenuRef.current && !sysMenuRef.current.contains(e.target as Node)) {
        setSysMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSysMenuOpen(false);
    };
    window.addEventListener('mousedown', onMouseDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onMouseDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [sysMenuOpen]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdkOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const apps = useMemo(
    () => buildApps(stateQuery.data?.state, shardsQuery.data, { showInternal }),
    [stateQuery.data, shardsQuery.data, showInternal],
  );
  const groups = useMemo(() => buildAppGroups(apps), [apps]);

  // Extract active appId from `/apps/<appId>/...` (path includes basepath or stripped pathname).
  const activeAppId = useMemo(() => {
    const m = pathname.match(/\/apps\/([^/]+)/);
    return m ? decodeURIComponent(m[1]) : null;
  }, [pathname]);

  useEffect(() => {
    if (!activeAppId) return;
    const active = apps.find((a) => a.id === activeAppId);
    if (active && active.envName !== null) {
      setExpandedGroups((prev) => (prev[active.groupName] ? prev : { ...prev, [active.groupName]: true }));
    }
  }, [activeAppId, apps]);

  const nodes = Object.values(stateQuery.data?.state.nodes ?? {});
  const readyNodes = nodes.filter((n) => n.status === 'Ready').length;
  const kvCount = Object.keys(stateQuery.data?.state.kv ?? {}).length;
  const streamCount = Object.keys(stateQuery.data?.state.streams ?? {}).length + 1;
  const activeSandboxes =
    (sandboxesQuery.data?.sessions?.length ?? 0) +
    Object.values(sandboxesQuery.data?.nodes ?? {}).reduce((a, n) => a + n.active_execs, 0);
  const activeAlerts = alertsQuery.data?.active?.length ?? 0;
  const authRealmCount = Object.keys(stateQuery.data?.state.auth_realms ?? {}).length;
  const estMonthlyUsd =
    costsQuery.data?.cluster_total.estimated_monthly_total_usd ??
    metricsQuery.data?.s3_cost?.estimated_monthly_total_usd ??
    0;

  const systemItems: Array<{ to: string; label: string; meta: ReactNode; alert?: boolean }> = [
    { to: '/system/ci', label: 'CI Pipelines', meta: 'nix' },
    { to: '/system/sandboxes', label: 'Sandboxes', meta: activeSandboxes },
    { to: '/system/telemetry', label: 'Logs & Traces', meta: 'otel' },
    { to: '/system/streams', label: 'Streams', meta: streamCount },
    { to: '/system/cluster', label: 'Cluster & Nodes', meta: `${readyNodes}/${nodes.length}` },
    { to: '/system/kv', label: 'KV & Leases', meta: kvCount },
    { to: '/system/storage', label: 'Storage & Shards', meta: shardsQuery.data?.length ?? 0 },
    { to: '/system/alerts', label: 'Alerts', meta: activeAlerts, alert: activeAlerts > 0 },
    { to: '/system/auth', label: 'Edge Auth', meta: authRealmCount },
    { to: '/system/cost', label: 'Cost (AWS S3)', meta: `${fmtUsd(estMonthlyUsd)}/mo` },
  ];
  const activeSystemItem = systemItems.find((item) => pathname.includes(item.to)) ?? null;

  const toggleInternal = () => {
    const next = !showInternal;
    setShowInternal(next);
    try {
      localStorage.setItem(INTERNAL_KEY, next ? '1' : '0');
    } catch {
      // ignore
    }
  };

  const saveToken = () => {
    setAuthToken(tokenDraft);
    setAuthOpen(false);
    toast(tokenDraft.trim() ? 'API token saved' : 'API token cleared');
    void queryClient.invalidateQueries();
  };

  const isConnected = stateQuery.isSuccess;
  const authError = stateQuery.error instanceof Error ? stateQuery.error.message : null;

  return (
    <MetricsHistoryProvider
      state={stateQuery.data}
      metrics={metricsQuery.data}
      shards={shardsQuery.data}
    >
      <TopbarContext.Provider value={setTopbar}>
        <div className="shell">
          <aside className="sidebar">
            <div className="brand">
              <Link to="/apps" className="brand-mark">
                <BrandLogo />
                ALAKIR
              </Link>
              <button
                type="button"
                className="env-tag"
                title={
                  me
                    ? `Signed in as ${me.email} (${me.method}) — click for session & token`
                    : 'Click to sign in or configure API token'
                }
                style={{ color: isConnected ? 'var(--ok)' : authError ? 'var(--bad)' : 'var(--mut)' }}
                onClick={() => {
                  setTokenDraft(getAuthToken());
                  setAuthOpen(true);
                }}
              >
                {me
                  ? me.email.split('@')[0].slice(0, 14)
                  : isConnected
                    ? 'connected'
                    : authError
                      ? 'sign in'
                      : 'token'}
              </button>
            </div>

            <nav className="nav">
              <div className="nav-sec">
                <span>Apps</span>
                <button
                  type="button"
                  className="nav-sec-btn"
                  title="Toggle built-in system apps (_ci, _temporal)"
                  onClick={toggleInternal}
                >
                  {showInternal ? '− internal' : '+ internal'}
                </button>
              </div>

              <Link
                to="/apps"
                className={`nav-item${pathname.endsWith('/apps') || pathname.endsWith('/apps/') ? ' active' : ''}`}
              >
                <span className="nav-left">All Apps</span>
                <span className="nav-meta">{groups.length}</span>
              </Link>

              {groups.map((g) => {
                if (!g.grouped) {
                  const a = g.envs[0];
                  const isSel = activeAppId === a.id;
                  const ok = !a.service || a.healthyAllocs >= a.targetReplicas;
                  return (
                    <div key={g.name}>
                      <Link
                        to="/apps/$appId"
                        params={{ appId: a.id }}
                        className="nav-item"
                      >
                        <span className="nav-left">
                          <span className={`dot ${ok ? 'dot-ok' : 'dot-bad'}`} />
                          <span className="nav-name">{isSel ? <strong>{a.name}</strong> : a.name}</span>
                        </span>
                        <span className="nav-meta">
                          {a.service ? `${a.healthyAllocs}/${a.targetReplicas}` : 'ok'}
                        </span>
                      </Link>
                      {isSel && <AppSubNav appId={a.id} app={a} deep={false} pathname={pathname} />}
                    </div>
                  );
                }

                const hasSel = g.envs.some((e) => e.id === activeAppId);
                const isOpen = !!expandedGroups[g.name] || hasSel;
                const allOk = g.envs.every((a) => !a.service || a.healthyAllocs >= a.targetReplicas);
                return (
                  <div key={g.name}>
                    <button
                      type="button"
                      className="nav-item"
                      onClick={() => {
                        if (isOpen) {
                          setExpandedGroups((prev) => ({ ...prev, [g.name]: false }));
                        } else {
                          setExpandedGroups((prev) => ({ ...prev, [g.name]: true }));
                          if (!hasSel) {
                            void navigate({ to: '/apps/$appId', params: { appId: g.envs[0].id } });
                          }
                        }
                      }}
                    >
                      <span className="nav-left">
                        <span className={`dot ${allOk ? 'dot-ok' : 'dot-bad'}`} />
                        <span className="nav-name">{hasSel ? <strong>{g.name}</strong> : g.name}</span>
                      </span>
                      <span className="nav-meta">
                        {g.envs.length} {g.envs.length === 1 ? 'env' : 'envs'}
                      </span>
                    </button>
                    {isOpen &&
                      g.envs.map((a) => {
                        const isEnvSel = activeAppId === a.id;
                        return (
                          <div key={a.id}>
                            <Link
                              to="/apps/$appId"
                              params={{ appId: a.id }}
                              className={`nav-env${isEnvSel ? ' active' : ''}`}
                            >
                              <span className="nav-left">
                                <span className="nav-chev">{isEnvSel ? '▾' : '▸'}</span>
                                <span className="nav-name">{a.envName || 'default'}</span>
                              </span>
                              <span className="nav-meta">
                                {a.service ? `${a.healthyAllocs}/${a.targetReplicas}` : 'ok'}
                              </span>
                            </Link>
                            {isEnvSel && <AppSubNav appId={a.id} app={a} deep pathname={pathname} />}
                          </div>
                        );
                      })}
                  </div>
                );
              })}

            </nav>

            <div className="sys-menu" ref={sysMenuRef}>
              {sysMenuOpen && (
                <div className="sys-popover" role="menu" aria-label="System">
                  <div className="nav-sec">System (Operator)</div>
                  {systemItems.map((item) => (
                    <Link
                      key={item.to}
                      to={item.to}
                      role="menuitem"
                      className={`nav-item${pathname.includes(item.to) ? ' active' : ''}`}
                      onClick={() => setSysMenuOpen(false)}
                    >
                      <span className="nav-left">{item.label}</span>
                      <span className={`nav-meta${item.alert ? ' alert' : ''}`}>{item.meta}</span>
                    </Link>
                  ))}
                </div>
              )}
              <button
                type="button"
                className={`nav-item sys-trigger${activeSystemItem ? ' active' : ''}`}
                aria-haspopup="menu"
                aria-expanded={sysMenuOpen}
                onClick={() => setSysMenuOpen((v) => !v)}
              >
                <span className="nav-left">
                  <span className="nav-name">
                    {activeSystemItem ? `System · ${activeSystemItem.label}` : 'System'}
                  </span>
                </span>
                <span className="sys-trigger-right">
                  {activeAlerts > 0 && (
                    <span className="nav-meta alert">
                      {activeAlerts} {activeAlerts === 1 ? 'alert' : 'alerts'}
                    </span>
                  )}
                  <span className="nav-chev">{sysMenuOpen ? '▾' : '▴'}</span>
                </span>
              </button>
            </div>

            <div className="sidebar-foot">
              {isConnected ? (
                <>
                  <span className="ok" style={{ fontWeight: 600 }}>
                    ● cluster healthy
                  </span>
                  <span>
                    {readyNodes}/{nodes.length} nodes
                  </span>
                </>
              ) : (
                <>
                  <span className="bad">● {authError ? 'disconnected' : 'connecting…'}</span>
                  <span />
                </>
              )}
            </div>
          </aside>

          <div className="main">
            <header className="topbar">
              <div className="crumb">{topbar.crumb}</div>
              <div className="top-actions">
                <button
                  type="button"
                  className="cmdk-trigger"
                  title="Jump anywhere (⌘K / Ctrl+K)"
                  onClick={() => setCmdkOpen(true)}
                >
                  <span>Go to…</span>
                  <kbd>⌘K</kbd>
                </button>
                {topbar.actions}
              </div>
            </header>

            <main className="content">
              {authError && (
                <div className="err-banner">
                  <span>{authError}</span>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <a href={edgeLoginUrl()} className="btn btn-xs btn-ink">
                      Sign In
                    </a>
                    <button
                      type="button"
                      className="btn btn-xs"
                      onClick={() => {
                        setTokenDraft(getAuthToken());
                        setAuthOpen(true);
                      }}
                    >
                      Set Auth Token
                    </button>
                  </div>
                </div>
              )}
              <Outlet />
            </main>
          </div>
        </div>

        <CommandPalette
          open={cmdkOpen}
          onClose={() => setCmdkOpen(false)}
          activeAppId={activeAppId}
          state={stateQuery.data?.state}
          shards={shardsQuery.data}
        />

        {authOpen && (
          <Modal
            title="Authentication & Session"
            onClose={() => setAuthOpen(false)}
            footer={
              <>
                <button type="button" className="btn" onClick={() => setAuthOpen(false)}>
                  Close
                </button>
                <button type="button" className="btn btn-ink" onClick={saveToken}>
                  Save Token
                </button>
              </>
            }
          >
            <div className="field" style={{ marginBottom: 16 }}>
              <label>Edge Auth Session (Passkey / OIDC)</label>
              {me ? (
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                    padding: '10px 12px',
                    borderRadius: 6,
                    border: '1px solid var(--line)',
                    background: 'var(--bg-2)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {me.email}
                    </span>
                    <Badge tone="ok">{me.method}</Badge>
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                    <span className="mut" style={{ fontSize: 12 }}>
                      realm: <span className="mono">{me.realm}</span>
                    </span>
                    {me.roles.map((r) => (
                      <Badge key={r} tone="type">
                        {r}
                      </Badge>
                    ))}
                  </div>
                  <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                    <Link
                      to="/system/auth"
                      className="btn btn-xs"
                      onClick={() => setAuthOpen(false)}
                    >
                      Manage Realms &amp; Users
                    </Link>
                    <button
                      type="button"
                      className="btn btn-xs"
                      style={{ color: 'var(--bad)' }}
                      onClick={() => void logoutEdgeSession()}
                    >
                      Sign Out
                    </button>
                  </div>
                </div>
              ) : (
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <a href={edgeLoginUrl()} className="btn btn-ink">
                    Sign in with Passkey / OIDC
                  </a>
                  <span className="mut" style={{ fontSize: 12 }}>
                    Uses short-lived cookie with automatic 14-day refresh
                  </span>
                </div>
              )}
            </div>

            <div className="field">
              <label htmlFor="alakir-token-input">
                Break-Glass API Bearer Token (optional, stored in localStorage)
              </label>
              <input
                id="alakir-token-input"
                type="password"
                value={tokenDraft}
                placeholder="Leave blank when using Edge Auth cookie session"
                onChange={(e) => setTokenDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') saveToken();
                }}
              />
            </div>
          </Modal>
        )}
      </TopbarContext.Provider>
    </MetricsHistoryProvider>
  );
}

function AppSubNav({
  appId,
  app,
  deep,
  pathname,
}: {
  appId: string;
  app: ReturnType<typeof buildApps>[number];
  deep: boolean;
  pathname: string;
}) {
  const brCnt = app.dbs.reduce((acc, d) => acc + Object.keys(d.branches ?? {}).length, 0);
  const enc = encodeURIComponent(appId);
  const hasSandboxCap =
    app.services.some((s) => !!s.spec.capabilities?.sandbox) ||
    app.workers.some((w) => !!w.spec.capabilities?.sandbox);
  const items: Array<{
    to:
      | '/apps/$appId'
      | '/apps/$appId/deploys'
      | '/apps/$appId/logs'
      | '/apps/$appId/workflows'
      | '/apps/$appId/databases'
      | '/apps/$appId/dos'
      | '/apps/$appId/sandboxes'
      | '/apps/$appId/secrets';
    label: string;
    meta: string;
    active: boolean;
  }> = [
    {
      to: '/apps/$appId',
      label: 'Overview',
      meta: '',
      active: pathname.endsWith(`/apps/${enc}`) || pathname.endsWith(`/apps/${appId}`),
    },
    {
      to: '/apps/$appId/deploys',
      label: 'Deployments',
      meta: app.service
        ? `gen ${app.service.generation}`
        : app.worker
          ? `gen ${app.worker.generation}`
          : '0',
      active: pathname.includes('/deploys'),
    },
    {
      to: '/apps/$appId/logs',
      label: 'Logs',
      meta: app.service ? 'live' : '—',
      active: pathname.includes('/logs'),
    },
    {
      to: '/apps/$appId/workflows',
      label: 'Workflows',
      meta: `${app.workflows.length + app.schedules.length}`,
      active: pathname.includes('/workflows'),
    },
    {
      to: '/apps/$appId/databases',
      label: 'Databases',
      meta: `${brCnt} br`,
      active: pathname.includes('/databases'),
    },
    {
      to: '/apps/$appId/dos',
      label: 'Durable Objects',
      meta: `${app.dos.length}`,
      active: pathname.includes('/dos'),
    },
    ...(hasSandboxCap || pathname.includes('/sandboxes')
      ? [
          {
            to: '/apps/$appId/sandboxes' as const,
            label: 'Sandboxes',
            meta: hasSandboxCap ? 'on' : '—',
            active: pathname.includes('/sandboxes'),
          },
        ]
      : []),
    {
      to: '/apps/$appId/secrets',
      label: 'Secrets & Env',
      meta: '',
      active: pathname.includes('/secrets'),
    },
  ];

  return (
    <>
      {items.map((item) => (
        <Link
          key={item.to}
          to={item.to}
          params={{ appId }}
          className={`nav-sub${deep ? ' deep' : ''}${item.active ? ' active' : ''}`}
        >
          <span>{item.label}</span>
          <span className="nav-meta">{item.meta}</span>
        </Link>
      ))}
    </>
  );
}
