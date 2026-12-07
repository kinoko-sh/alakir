import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import { encodeUtf8Base64 } from '../lib/format';
import { Modal, useToast } from './Primitives';

const DEFAULT_DEPLOY_SPEC = JSON.stringify(
  {
    name: 'my-service',
    store_path: '/nix/store/00000000000000000000000000000000-app',
    exec: ['bin/server'],
    replicas: 2,
    routes: [{ host: 'app.alakir.local', path_prefix: '/' }],
    resources: { memory_mb: 256, cpu_millicores: 250 },
  },
  null,
  2,
);

export function DeployServiceModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [jsonText, setJsonText] = useState(DEFAULT_DEPLOY_SPEC);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    try {
      const spec = JSON.parse(jsonText) as { name?: string };
      await apiFetch('POST', '/v1/deploy', spec);
      toast(`Deployed ${spec.name || 'service'}`);
      void qc.invalidateQueries();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Deploy Service Spec (JSON)"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Deploying…' : 'Deploy'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="deploy-spec-json">ServiceSpec JSON</label>
        <textarea
          id="deploy-spec-json"
          rows={12}
          value={jsonText}
          onChange={(e) => setJsonText(e.target.value)}
        />
      </div>
    </Modal>
  );
}

export function CreateDbModal({
  defaultName = '',
  onClose,
}: {
  defaultName?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState(defaultName);
  const [replicas, setReplicas] = useState(3);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const clean = name.trim();
    if (!clean) return toast('Enter a database name');
    setBusy(true);
    try {
      await apiFetch('POST', '/v1/databases', {
        name: clean,
        replicas,
        pg_port: 5432,
        lease_ttl_ms: 10000,
        fence_margin_ms: 2000,
        placement: {},
      });
      toast(`Created DB ${clean}`);
      void qc.invalidateQueries();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Create Managed Postgres Database"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Creating…' : 'Create Database'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="db-name">Database Name</label>
        <input
          id="db-name"
          type="text"
          placeholder="e.g. billing"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="db-replicas">Safekeeper Replicas</label>
        <input
          id="db-replicas"
          type="number"
          min={1}
          max={5}
          value={replicas}
          onChange={(e) => setReplicas(Math.max(1, Number(e.target.value) || 1))}
        />
      </div>
    </Modal>
  );
}

export function SetSecretModal({
  defaultName = '',
  onClose,
}: {
  defaultName?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState(defaultName);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const clean = name.trim();
    if (!clean) return toast('Enter a secret name');
    setBusy(true);
    try {
      const bytes = Array.from(new TextEncoder().encode(value));
      const enc = clean.split('/').map(encodeURIComponent).join('/');
      await apiFetch('PUT', `/v1/secrets/${enc}`, { value: bytes });
      toast(`Saved secret ${clean}`);
      void qc.invalidateQueries();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Set Encrypted Cluster Secret"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Saving…' : 'Save Secret'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="sec-name">Secret Name</label>
        <input
          id="sec-name"
          type="text"
          placeholder="e.g. stripe_api_key"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="sec-val">Plaintext Value (encrypted in Core Raft)</label>
        <textarea
          id="sec-val"
          rows={4}
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
      </div>
    </Modal>
  );
}

export function DeployWorkerModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const clean = name.trim();
    if (!clean || !file) return toast('Provide a worker name and .wasm file');
    setBusy(true);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = '';
      for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
      await apiFetch('POST', '/v1/workers', {
        name: clean,
        wasm_b64: btoa(bin),
        routes: [],
        do_classes: [],
        env: {},
        databases: [],
      });
      toast(`Deployed worker ${clean}`);
      void qc.invalidateQueries();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Deploy Wasm Worker"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Deploying…' : 'Deploy Worker'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="wk-name">Worker Name</label>
        <input
          id="wk-name"
          type="text"
          placeholder="e.g. edge-api"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="wk-file">Compiled .wasm Module</label>
        <input
          id="wk-file"
          type="file"
          accept=".wasm,application/wasm"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />
      </div>
    </Modal>
  );
}

export function CreateBranchModal({
  dbName,
  defaultParent = 'main',
  onClose,
}: {
  dbName: string;
  defaultParent?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [parent, setParent] = useState(defaultParent);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const clean = name.trim();
    if (!clean) return toast('Enter a branch name');
    setBusy(true);
    try {
      await apiFetch('POST', `/v1/databases/${encodeURIComponent(dbName)}/branches`, {
        name: clean,
        parent: parent.trim() || 'main',
      });
      toast(`Created branch ${dbName}/${clean}`);
      void qc.invalidateQueries();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={`Fork Branch · ${dbName}`}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Creating…' : 'Create Branch'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="br-name">New Branch Name</label>
        <input
          id="br-name"
          type="text"
          placeholder="e.g. preview-pr-42"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="br-parent">Parent Branch</label>
        <input
          id="br-parent"
          type="text"
          value={parent}
          onChange={(e) => setParent(e.target.value)}
        />
      </div>
    </Modal>
  );
}

export function PutKvModal({
  defaultKey = '',
  onClose,
}: {
  defaultKey?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [key, setKey] = useState(defaultKey);
  const [val, setVal] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const clean = key.trim().replace(/^\/+/, '');
    if (!clean) return toast('Enter a KV key');
    setBusy(true);
    try {
      const bytes = Array.from(new TextEncoder().encode(val));
      await apiFetch('PUT', `/v1/kv/${clean}`, {
        value: bytes,
        expected_version: null,
      });
      toast(`Put ${clean}`);
      void qc.invalidateQueries();
      onClose();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Put Core Raft KV Entry"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Saving…' : 'Put Key'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="kv-key">Key</label>
        <input
          id="kv-key"
          type="text"
          placeholder="e.g. config/feature_flag"
          value={key}
          onChange={(e) => setKey(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="kv-val">Value (UTF-8)</label>
        <textarea
          id="kv-val"
          rows={4}
          value={val}
          onChange={(e) => setVal(e.target.value)}
        />
      </div>
    </Modal>
  );
}

export { encodeUtf8Base64 };
