import { useMemo, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type {
  AuthRealmSpec,
  AuthUserView,
  CreateAuthInviteRequest,
  CreateAuthInviteResponse,
  SignupPolicy,
  UpdateAuthUserRequest,
} from '../api/generated';
import { queryKeys, useAuthRealms, useAuthUsers, useClusterState } from '../api/queries';
import { fmtRelMs } from '../lib/format';
import {
  Badge,
  CodeBlock,
  EmptyState,
  Modal,
  Panel,
  StatCard,
  useToast,
  type BadgeTone,
} from '../components/Primitives';
import { useTopbar } from '../components/Shell';

function formatSignup(policy?: SignupPolicy): string {
  if (!policy || policy.kind === 'invite_only') return 'invite_only';
  if (policy.kind === 'open') return 'open';
  return `domains(${policy.domains.join(', ')})`;
}

function signupTone(policy?: SignupPolicy): BadgeTone {
  if (!policy || policy.kind === 'invite_only') return 'type';
  if (policy.kind === 'domains') return 'cache';
  return 'warn';
}

function defaultHostForRealm(
  realm: string,
  state: ReturnType<typeof useClusterState>['data'],
): string {
  if (realm === '_cluster') {
    const kvHost = state?.state.kv?.['system/control_host']?.value;
    if (kvHost && kvHost.length > 0) {
      try {
        const decoded = new TextDecoder().decode(new Uint8Array(kvHost)).trim();
        if (decoded) return decoded;
      } catch {
        // fallback to window host
      }
    }
    return typeof window !== 'undefined' ? window.location.host : '';
  }
  for (const svc of Object.values(state?.state.services ?? {})) {
    for (const r of svc.spec.routes ?? []) {
      if (r.auth?.realm === realm) return r.host;
    }
  }
  for (const w of Object.values(state?.state.workers ?? {})) {
    for (const r of w.spec.routes ?? []) {
      if (r.auth?.realm === realm) return r.host;
    }
  }
  return typeof window !== 'undefined' ? window.location.host : '';
}

export function SysAuthPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const stateQuery = useClusterState();
  const realmsQuery = useAuthRealms(true, 5000);

  const realms = useMemo(() => {
    const list = [...(realmsQuery.data ?? Object.values(stateQuery.data?.state.auth_realms ?? {}))];
    list.sort((a, b) => {
      if (a.name === '_cluster') return -1;
      if (b.name === '_cluster') return 1;
      return a.name.localeCompare(b.name);
    });
    return list;
  }, [realmsQuery.data, stateQuery.data]);

  const [selectedRealmName, setSelectedRealmName] = useState<string>('');
  const activeRealmName = useMemo(() => {
    if (selectedRealmName && realms.some((r) => r.name === selectedRealmName)) {
      return selectedRealmName;
    }
    return realms[0]?.name ?? null;
  }, [realms, selectedRealmName]);

  const usersQuery = useAuthUsers(activeRealmName, !!activeRealmName, 5000);
  const users = usersQuery.data ?? [];

  // Modals state
  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteRealm, setInviteRealm] = useState('_cluster');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRoles, setInviteRoles] = useState('admin');
  const [inviteHost, setInviteHost] = useState('');
  const [inviteHours, setInviteHours] = useState('24');
  const [inviteBusy, setInviteBusy] = useState(false);
  const [createdInvite, setCreatedInvite] = useState<CreateAuthInviteResponse | null>(null);

  const [realmModalOpen, setRealmModalOpen] = useState(false);
  const [realmEditing, setRealmEditing] = useState<AuthRealmSpec | null>(null);
  const [realmName, setRealmName] = useState('_cluster');
  const [realmSignupKind, setRealmSignupKind] = useState<'invite_only' | 'domains' | 'open'>('invite_only');
  const [realmDomains, setRealmDomains] = useState('');
  const [realmPasskeys, setRealmPasskeys] = useState(true);
  const [realmRequireUv, setRealmRequireUv] = useState(true);
  const [realmEnforceUi, setRealmEnforceUi] = useState(false);
  const [realmRpId, setRealmRpId] = useState('');
  const [realmBusy, setRealmBusy] = useState(false);

  const [rolesUser, setRolesUser] = useState<AuthUserView | null>(null);
  const [rolesDraft, setRolesDraft] = useState('');
  const [rolesBusy, setRolesBusy] = useState(false);

  const openInviteModal = (realm?: string) => {
    const r = realm || activeRealmName || '_cluster';
    setInviteRealm(r);
    setInviteEmail('');
    setInviteRoles(r === '_cluster' ? 'admin' : '');
    setInviteHost(defaultHostForRealm(r, stateQuery.data));
    setInviteHours('24');
    setCreatedInvite(null);
    setInviteOpen(true);
  };

  const openRealmModal = (existing?: AuthRealmSpec) => {
    setRealmEditing(existing ?? null);
    setRealmName(existing?.name ?? (realms.some((r) => r.name === '_cluster') ? '' : '_cluster'));
    const kind = existing?.signup?.kind ?? 'invite_only';
    setRealmSignupKind(kind);
    setRealmDomains(existing?.signup?.kind === 'domains' ? existing.signup.domains.join(', ') : '');
    setRealmPasskeys(existing?.passkeys ?? true);
    setRealmRequireUv(existing?.require_uv ?? true);
    setRealmEnforceUi(existing?.enforce_ui ?? false);
    setRealmRpId(existing?.rp_id ?? '');
    setRealmModalOpen(true);
  };

  const refreshAuthQueries = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.authRealms });
    void queryClient.invalidateQueries({ queryKey: queryKeys.state });
    if (activeRealmName) {
      void queryClient.invalidateQueries({ queryKey: queryKeys.authUsers(activeRealmName) });
    }
  };

  const submitInvite = async () => {
    const email = inviteEmail.trim();
    if (!email) {
      toast('Email is required');
      return;
    }
    setInviteBusy(true);
    try {
      const roles = inviteRoles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const hrs = Math.max(1, Number(inviteHours) || 24);
      const body: CreateAuthInviteRequest = {
        email,
        roles,
        ttl_secs: Math.round(hrs * 3600),
        host: inviteHost.trim() || null,
      };
      const res = await apiFetch<CreateAuthInviteResponse>(
        'POST',
        `/v1/auth/realms/${encodeURIComponent(inviteRealm)}/invites`,
        body,
      );
      setCreatedInvite(res);
      toast(`Invite created for ${res.email}`);
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setInviteBusy(false);
    }
  };

  const submitRealm = async () => {
    const name = realmName.trim();
    if (!name) {
      toast('Realm name is required');
      return;
    }
    setRealmBusy(true);
    try {
      const signup: SignupPolicy =
        realmSignupKind === 'open'
          ? { kind: 'open' }
          : realmSignupKind === 'domains'
            ? {
                kind: 'domains',
                domains: realmDomains
                  .split(',')
                  .map((s) => s.trim().toLowerCase())
                  .filter(Boolean),
              }
            : { kind: 'invite_only' };
      const spec: AuthRealmSpec = {
        ...(realmEditing ?? {}),
        name,
        signup,
        passkeys: realmPasskeys,
        require_uv: name === '_cluster' ? true : realmRequireUv,
        oidc: realmEditing?.oidc ?? [],
        rp_id: realmRpId.trim() || null,
        access_ttl_secs: realmEditing?.access_ttl_secs ?? (name === '_cluster' ? 300 : 900),
        session_ttl_secs: realmEditing?.session_ttl_secs ?? 1_209_600,
        revocation_epoch: realmEditing?.revocation_epoch ?? 1,
        key_version: realmEditing?.key_version ?? 1,
        enforce_ui: name === '_cluster' ? realmEnforceUi : false,
      };
      await apiFetch('PUT', `/v1/auth/realms/${encodeURIComponent(name)}`, spec);
      toast(`Saved realm '${name}'`);
      setRealmModalOpen(false);
      setSelectedRealmName(name);
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setRealmBusy(false);
    }
  };

  const toggleClusterEnforceUi = async (r: AuthRealmSpec) => {
    const next = !r.enforce_ui;
    if (
      next &&
      !window.confirm(
        'Enable _cluster UI gate? Unauthenticated browsers on / and /ui will redirect to /__alakir_auth/login. (Make sure you already enrolled a passkey; ALAKIR_TOKEN remains break-glass on /v1/*.)',
      )
    ) {
      return;
    }
    try {
      await apiFetch('PUT', '/v1/auth/realms/_cluster', { ...r, enforce_ui: next });
      toast(next ? '_cluster UI gate enabled' : '_cluster UI gate disabled');
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const revokeAll = async (realm: string) => {
    if (
      !window.confirm(
        `Revoke ALL active access tokens and refresh sessions in realm '${realm}'? Every user in this realm will need to sign in again.`,
      )
    ) {
      return;
    }
    try {
      await apiFetch('POST', `/v1/auth/realms/${encodeURIComponent(realm)}/revoke-all`, {});
      toast(`Revoked all sessions in '${realm}'`);
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const rotateKey = async (realm: string) => {
    if (
      !window.confirm(
        `Rotate HKDF signing key version for realm '${realm}'? Active short-lived access cookies will rotate on next refresh.`,
      )
    ) {
      return;
    }
    try {
      await apiFetch('POST', `/v1/auth/realms/${encodeURIComponent(realm)}/rotate-key`, {});
      toast(`Rotated signing key for '${realm}'`);
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const deleteRealm = async (realm: string) => {
    if (!window.confirm(`Delete unused auth realm '${realm}'?`)) return;
    try {
      await apiFetch('DELETE', `/v1/auth/realms/${encodeURIComponent(realm)}`);
      toast(`Deleted realm '${realm}'`);
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const toggleUserDisabled = async (u: AuthUserView) => {
    const nextDisabled = !u.disabled;
    const body: UpdateAuthUserRequest = { disabled: nextDisabled };
    try {
      await apiFetch(
        'PATCH',
        `/v1/auth/realms/${encodeURIComponent(u.realm)}/users/${encodeURIComponent(u.id)}`,
        body,
      );
      toast(nextDisabled ? `Disabled ${u.email}` : `Re-enabled ${u.email}`);
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const saveUserRoles = async () => {
    if (!rolesUser) return;
    setRolesBusy(true);
    try {
      const roles = rolesDraft
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const body: UpdateAuthUserRequest = { roles };
      await apiFetch(
        'PATCH',
        `/v1/auth/realms/${encodeURIComponent(rolesUser.realm)}/users/${encodeURIComponent(rolesUser.id)}`,
        body,
      );
      toast(`Updated roles for ${rolesUser.email}`);
      setRolesUser(null);
      refreshAuthQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setRolesBusy(false);
    }
  };

  const copyInviteUrl = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      toast('Invite URL copied to clipboard');
    } catch {
      toast('Copy failed — select URL manually');
    }
  };

  const topActions = useMemo(
    () => (
      <div style={{ display: 'flex', gap: 8 }}>
        <button type="button" className="btn" onClick={() => openRealmModal()}>
          + Realm
        </button>
        <button
          type="button"
          className="btn btn-ink"
          disabled={realms.length === 0}
          onClick={() => openInviteModal()}
        >
          + Mint Invite
        </button>
      </div>
    ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [realms.length, activeRealmName, stateQuery.data],
  );

  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Edge Auth</span>
    </>,
    topActions,
  );

  const clusterRealm = realms.find((r) => r.name === '_cluster') ?? null;
  const nodes = Object.values(stateQuery.data?.state.nodes ?? {});
  const readyNodes = nodes.filter((n) => n.status === 'Ready');
  const authV1Ready = readyNodes.filter((n) => n.labels?.['_feature_auth_v1'] === 'true').length;
  const authDb = stateQuery.data?.state.databases?.['_auth'];
  const activeUserCount = users.filter((u) => !u.disabled).length;
  const disabledUserCount = users.filter((u) => u.disabled).length;

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Auth Realms"
          delta={clusterRealm ? '_cluster ready' : 'unconfigured'}
          deltaTone={clusterRealm ? 'ok' : undefined}
          value={realms.length}
          sub={authDb ? `_auth DB · ${authDb.members?.length ?? 0}/${authDb.spec.replicas} replicas` : '_auth DB not bootstrapped'}
        />
        <StatCard
          label="_cluster UI Gate"
          delta={clusterRealm?.enforce_ui ? 'enforced' : 'off'}
          deltaTone={clusterRealm?.enforce_ui ? 'ok' : 'bad'}
          value={clusterRealm?.enforce_ui ? 'Protected' : 'Open'}
          sub={
            clusterRealm
              ? `epoch ${clusterRealm.revocation_epoch ?? 1} · key v${clusterRealm.key_version ?? 1}`
              : 'upsert _cluster to gate /ui'
          }
        />
        <StatCard
          label={activeRealmName ? `Users (${activeRealmName})` : 'Users'}
          delta={disabledUserCount > 0 ? `${disabledUserCount} disabled` : 'all active'}
          deltaTone={disabledUserCount > 0 ? 'bad' : 'ok'}
          value={activeUserCount}
          sub="stored in isolated _auth Mini-Neon DB"
        />
        <StatCard
          label="Rollout Gate (_feature_auth_v1)"
          delta={readyNodes.length > 0 && authV1Ready === readyNodes.length ? 'ready' : 'rolling'}
          deltaTone={readyNodes.length > 0 && authV1Ready === readyNodes.length ? 'ok' : 'bad'}
          value={`${authV1Ready}/${readyNodes.length}`}
          sub="fail-closed mixed-version guard"
        />
      </div>

      <Panel title="Auth Realms" meta={`${realms.length} realm(s)`}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Realm</th>
                <th>Signup Policy</th>
                <th>Methods</th>
                <th>Epoch / Key</th>
                <th>TTL (at / rt)</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {realms.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut">
                    No auth realms configured yet. Click <strong>+ Realm</strong> to bootstrap{' '}
                    <span className="mono">_cluster</span> or declare <span className="mono">auth_realms</span> in{' '}
                    <span className="mono">flake.nix</span>.
                  </td>
                </tr>
              ) : (
                realms.map((r) => {
                  const isSel = r.name === activeRealmName;
                  const oidcList = r.oidc ?? [];
                  const atSec = r.access_ttl_secs || (r.name === '_cluster' ? 300 : 900);
                  const rtDays = Math.round((r.session_ttl_secs || 1_209_600) / 86_400);
                  return (
                    <tr
                      key={r.name}
                      style={isSel ? { background: 'var(--bg-2)' } : undefined}
                    >
                      <td>
                        <button
                          type="button"
                          className="btn btn-xs"
                          style={{ fontWeight: isSel ? 700 : 500 }}
                          onClick={() => setSelectedRealmName(r.name)}
                        >
                          <span className="mono">{r.name}</span>
                        </button>{' '}
                        {r.name === '_cluster' && (
                          <Badge tone={r.enforce_ui ? 'ok' : 'warn'}>
                            {r.enforce_ui ? 'ui gated' : 'ui open'}
                          </Badge>
                        )}
                      </td>
                      <td>
                        <Badge tone={signupTone(r.signup)}>{formatSignup(r.signup)}</Badge>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {r.passkeys !== false && (
                            <Badge tone="ok">{r.require_uv !== false ? 'passkey (UV)' : 'passkey'}</Badge>
                          )}
                          {oidcList.map((p) => (
                            <Badge key={p.id} tone="cache">
                              oidc:{p.id}
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="mono mut">
                        e{r.revocation_epoch ?? 1} · v{r.key_version ?? 1}
                      </td>
                      <td className="mono mut">
                        {Math.round(atSec / 60)}m / {rtDays}d
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => openInviteModal(r.name)}
                          >
                            Invite
                          </button>
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => openRealmModal(r)}
                          >
                            Edit
                          </button>
                          {r.name === '_cluster' && (
                            <button
                              type="button"
                              className="btn btn-xs"
                              onClick={() => void toggleClusterEnforceUi(r)}
                            >
                              {r.enforce_ui ? 'Disable /ui Gate' : 'Enable /ui Gate'}
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => void rotateKey(r.name)}
                          >
                            Rotate Key
                          </button>
                          <button
                            type="button"
                            className="btn btn-xs"
                            style={{ color: 'var(--bad)' }}
                            onClick={() => void revokeAll(r.name)}
                          >
                            Revoke All
                          </button>
                          {r.name !== '_cluster' && (
                            <button
                              type="button"
                              className="btn btn-xs"
                              style={{ color: 'var(--bad)' }}
                              onClick={() => void deleteRealm(r.name)}
                            >
                              Delete
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel
        title={activeRealmName ? `Users in '${activeRealmName}'` : 'Users'}
        meta={`${users.length} user(s)`}
      >
        {!activeRealmName ? (
          <EmptyState>Select or create a realm to manage users.</EmptyState>
        ) : usersQuery.isLoading ? (
          <EmptyState>Loading users from _auth…</EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Email</th>
                  <th>User ID</th>
                  <th>Roles</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="mut">
                      No users enrolled in <span className="mono">{activeRealmName}</span> yet. Click{' '}
                      <strong>+ Mint Invite</strong> to onboard the first user.
                    </td>
                  </tr>
                ) : (
                  users.map((u) => (
                    <tr key={u.id}>
                      <td className="mono" style={{ fontWeight: 500 }}>
                        {u.email}
                      </td>
                      <td className="mono mut">{u.id}</td>
                      <td>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {u.roles.length === 0 ? (
                            <span className="mut">none</span>
                          ) : (
                            u.roles.map((role) => (
                              <Badge key={role} tone="type">
                                {role}
                              </Badge>
                            ))
                          )}
                        </div>
                      </td>
                      <td>
                        <Badge tone={u.disabled ? 'bad' : 'ok'}>
                          {u.disabled ? 'disabled' : 'active'}
                        </Badge>
                      </td>
                      <td className="mono mut">
                        {u.created_at ? fmtRelMs(u.created_at * 1000) : '—'}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => {
                              setRolesUser(u);
                              setRolesDraft(u.roles.join(', '));
                            }}
                          >
                            Roles
                          </button>
                          <button
                            type="button"
                            className="btn btn-xs"
                            style={u.disabled ? undefined : { color: 'var(--bad)' }}
                            onClick={() => void toggleUserDisabled(u)}
                          >
                            {u.disabled ? 'Enable' : 'Disable'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {inviteOpen && (
        <Modal
          title="Mint One-Time Invite"
          onClose={() => setInviteOpen(false)}
          footer={
            createdInvite ? (
              <>
                <button type="button" className="btn" onClick={() => setInviteOpen(false)}>
                  Done
                </button>
                <button
                  type="button"
                  className="btn btn-ink"
                  onClick={() => void copyInviteUrl(createdInvite.url)}
                >
                  Copy Invite URL
                </button>
              </>
            ) : (
              <>
                <button type="button" className="btn" onClick={() => setInviteOpen(false)}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-ink"
                  disabled={inviteBusy}
                  onClick={() => void submitInvite()}
                >
                  {inviteBusy ? 'Minting…' : 'Mint Invite'}
                </button>
              </>
            )
          }
        >
          {createdInvite ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <p className="mut" style={{ margin: 0 }}>
                Single-use invite link for <span className="mono">{createdInvite.email}</span> in{' '}
                <span className="mono">{createdInvite.realm}</span> (prefetch-safe; consumed on Passkey
                enrollment or accept):
              </p>
              <CodeBlock>{createdInvite.url}</CodeBlock>
            </div>
          ) : (
            <>
              <div className="field">
                <label htmlFor="inv-realm">Realm</label>
                <select
                  id="inv-realm"
                  value={inviteRealm}
                  onChange={(e) => {
                    const next = e.target.value;
                    setInviteRealm(next);
                    setInviteHost(defaultHostForRealm(next, stateQuery.data));
                    if (next === '_cluster' && !inviteRoles) setInviteRoles('admin');
                  }}
                >
                  {realms.map((r) => (
                    <option key={r.name} value={r.name}>
                      {r.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="inv-email">Email</label>
                <input
                  id="inv-email"
                  type="email"
                  placeholder="ops@example.com"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="inv-roles">Roles (comma-separated)</label>
                <input
                  id="inv-roles"
                  type="text"
                  placeholder="admin"
                  value={inviteRoles}
                  onChange={(e) => setInviteRoles(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="inv-host">Public Host (for invite URL)</label>
                <input
                  id="inv-host"
                  type="text"
                  placeholder="alakir.example.com"
                  value={inviteHost}
                  onChange={(e) => setInviteHost(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="inv-ttl">Expires in (hours)</label>
                <input
                  id="inv-ttl"
                  type="number"
                  min={1}
                  max={168}
                  value={inviteHours}
                  onChange={(e) => setInviteHours(e.target.value)}
                />
              </div>
            </>
          )}
        </Modal>
      )}

      {realmModalOpen && (
        <Modal
          title={realmEditing ? `Edit Realm '${realmEditing.name}'` : 'Create Auth Realm'}
          onClose={() => setRealmModalOpen(false)}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setRealmModalOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-ink"
                disabled={realmBusy}
                onClick={() => void submitRealm()}
              >
                {realmBusy ? 'Saving…' : 'Save Realm'}
              </button>
            </>
          }
        >
          <div className="field">
            <label htmlFor="rlm-name">Realm Name</label>
            <input
              id="rlm-name"
              type="text"
              disabled={!!realmEditing}
              placeholder="_cluster or my-app"
              value={realmName}
              onChange={(e) => setRealmName(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="rlm-signup">Signup Policy</label>
            <select
              id="rlm-signup"
              value={realmSignupKind}
              onChange={(e) =>
                setRealmSignupKind(e.target.value as 'invite_only' | 'domains' | 'open')
              }
            >
              <option value="invite_only">Invite Only</option>
              <option value="domains">Allowed Email Domains</option>
              <option value="open">Open Signup</option>
            </select>
          </div>
          {realmSignupKind === 'domains' && (
            <div className="field">
              <label htmlFor="rlm-domains">Allowed Domains (comma-separated)</label>
              <input
                id="rlm-domains"
                type="text"
                placeholder="example.com, team.io"
                value={realmDomains}
                onChange={(e) => setRealmDomains(e.target.value)}
              />
            </div>
          )}
          <div className="field">
            <label htmlFor="rlm-rpid">Optional WebAuthn RP ID override</label>
            <input
              id="rlm-rpid"
              type="text"
              placeholder="Defaults to request host"
              value={realmRpId}
              onChange={(e) => setRealmRpId(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', marginTop: 8 }}>
            <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: 13 }}>
              <input
                type="checkbox"
                checked={realmPasskeys}
                onChange={(e) => setRealmPasskeys(e.target.checked)}
              />
              Enable Passkeys
            </label>
            <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: 13 }}>
              <input
                type="checkbox"
                checked={realmName.trim() === '_cluster' ? true : realmRequireUv}
                disabled={realmName.trim() === '_cluster'}
                onChange={(e) => setRealmRequireUv(e.target.checked)}
              />
              Require User Verification (UV)
            </label>
            {realmName.trim() === '_cluster' && (
              <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={realmEnforceUi}
                  onChange={(e) => setRealmEnforceUi(e.target.checked)}
                />
                Enforce /ui Gate
              </label>
            )}
          </div>
        </Modal>
      )}

      {rolesUser && (
        <Modal
          title={`Edit Roles — ${rolesUser.email}`}
          onClose={() => setRolesUser(null)}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setRolesUser(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-ink"
                disabled={rolesBusy}
                onClick={() => void saveUserRoles()}
              >
                {rolesBusy ? 'Saving…' : 'Save Roles'}
              </button>
            </>
          }
        >
          <div className="field">
            <label htmlFor="usr-roles">Roles (comma-separated)</label>
            <input
              id="usr-roles"
              type="text"
              value={rolesDraft}
              placeholder="admin, viewer"
              onChange={(e) => setRolesDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void saveUserRoles();
              }}
            />
          </div>
        </Modal>
      )}
    </>
  );
}
