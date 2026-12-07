import { createContext, useCallback, useContext, useState, type ReactNode } from 'react';
import { Sparkline } from './Sparkline';

export type BadgeTone = 'ok' | 'cache' | 'run' | 'warn' | 'bad' | 'mut' | 'type' | 'neutral';

export function Badge({
  tone = 'neutral',
  children,
}: {
  tone?: BadgeTone;
  children: ReactNode;
}) {
  const cls = tone === 'neutral' ? 'badge' : `badge b-${tone}`;
  return <span className={cls}>{children}</span>;
}

export function Panel({
  title,
  meta,
  actions,
  children,
}: {
  title?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      {(title || meta || actions) && (
        <div className="panel-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {title && <span className="panel-title">{title}</span>}
            {meta && <span className="panel-meta">{meta}</span>}
          </div>
          {actions && <div className="toolbar-right">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function StatCard({
  label,
  delta,
  deltaTone,
  value,
  sub,
  series,
  stroke,
  onClick,
}: {
  label: string;
  delta?: string;
  deltaTone?: 'ok' | 'bad';
  value: ReactNode;
  sub?: ReactNode;
  series?: readonly number[];
  stroke?: string;
  onClick?: () => void;
}) {
  return (
    <div className={`spark-card${onClick ? ' clickable' : ''}`} onClick={onClick}>
      <div className="spark-top">
        <span className="spark-lbl">{label}</span>
        {delta && <span className={`spark-delta${deltaTone ? ` ${deltaTone}` : ''}`}>{delta}</span>}
      </div>
      <div className="spark-val">{value}</div>
      {series && <Sparkline values={series} stroke={stroke} />}
      {sub && <div className="spark-sub">{sub}</div>}
    </div>
  );
}

export function Modal({
  title,
  onClose,
  footer,
  children,
}: {
  title: string;
  onClose: () => void;
  footer?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div
      className="modal-bg"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head">
          <span>{title}</span>
          <button className="btn btn-xs" type="button" onClick={onClose}>
            ✕
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function CodeBlock({ children }: { children: string }) {
  return <pre className="code-block">{children}</pre>;
}

export function EmptyState({ children }: { children: ReactNode }) {
  return (
    <div className="panel">
      <div className="panel-body mut">{children}</div>
    </div>
  );
}

export function BrandLogo() {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 16" aria-hidden="true">
      <path
        fill="#10263A"
        d="M 2 6 L 2 7 L 1 7 L 1 8 L 0 8 L 0 11 L 1 11 L 1 12 L 2 12 L 2 13 L 4 13 L 4 14 L 10 14 L 10 15 L 11 15 L 11 16 L 16 16 L 16 15 L 18 15 L 18 13 L 16 13 L 16 11 L 14 11 L 14 13 L 15 13 L 15 14 L 13 14 L 13 13 L 11 13 L 11 11 L 4 11 L 4 10 L 3 10 L 3 9 L 4 9 L 4 8 L 8 8 L 8 9 L 9 9 L 9 10 L 17 10 L 17 11 L 21 11 L 21 10 L 22 10 L 22 9 L 23 9 L 23 8 L 25 8 L 25 5 L 23 5 L 23 4 L 22 4 L 22 3 L 21 3 L 21 2 L 20 2 L 20 1 L 18 1 L 18 0 L 13 0 L 13 1 L 11 1 L 11 2 L 10 2 L 10 5 L 11 5 L 11 6 L 13 6 L 13 7 L 16 7 L 16 6 L 17 6 L 17 4 L 16 4 L 16 5 L 14 5 L 14 4 L 13 4 L 13 3 L 14 3 L 14 2 L 17 2 L 17 3 L 19 3 L 19 4 L 20 4 L 20 7 L 19 7 L 19 8 L 10 8 L 10 7 L 9 7 L 9 6 L 8 6 L 8 5 L 4 5 L 4 6 Z"
      />
    </svg>
  );
}

interface ToastCtx {
  toast: (msg: string) => void;
  copy: (text: string, label: string) => void;
}

const ToastContext = createContext<ToastCtx>({
  toast: () => {},
  copy: () => {},
});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [timerId, setTimerId] = useState<ReturnType<typeof setTimeout> | null>(null);

  const toast = useCallback(
    (next: string) => {
      if (timerId) clearTimeout(timerId);
      setMsg(next);
      setTimerId(setTimeout(() => setMsg(null), 2600));
    },
    [timerId],
  );

  const copy = useCallback(
    (text: string, label: string) => {
      if (!text) return;
      navigator.clipboard
        ?.writeText(text)
        .then(() => toast(`Copied ${label}`))
        .catch(() => toast('Copy failed'));
    },
    [toast],
  );

  return (
    <ToastContext.Provider value={{ toast, copy }}>
      {children}
      {msg && <div className="toast">{msg}</div>}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastCtx {
  return useContext(ToastContext);
}
