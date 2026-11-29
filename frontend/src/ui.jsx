import React from "react";

export const SEVERITY_STYLES = {
  DEBUG: "bg-slate-700/60 text-slate-300 ring-slate-600",
  INFO: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  WARNING: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  ERROR: "bg-red-500/15 text-red-300 ring-red-500/30",
  CRITICAL: "bg-fuchsia-500/20 text-fuchsia-300 ring-fuchsia-500/40",
};
export const SEVERITY_BAR = {
  DEBUG: "bg-slate-500", INFO: "bg-sky-500", WARNING: "bg-amber-500",
  ERROR: "bg-red-500", CRITICAL: "bg-fuchsia-500",
};

export const ALERT_STYLES = {
  low: "bg-slate-700/60 text-slate-300 ring-slate-600",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  high: "bg-red-500/15 text-red-300 ring-red-500/30",
  critical: "bg-fuchsia-500/20 text-fuchsia-300 ring-fuchsia-500/40",
};

export function AlertBadge({ severity }) {
  return (
    <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold uppercase ring-1 ring-inset ${ALERT_STYLES[severity] || ALERT_STYLES.low}`}>
      {severity}
    </span>
  );
}

export function SeverityBadge({ severity }) {
  return (
    <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ring-1 ring-inset ${SEVERITY_STYLES[severity] || SEVERITY_STYLES.DEBUG}`}>
      {severity}
    </span>
  );
}

export function Card({ title, right, children, className = "" }) {
  return (
    <section className={`rounded-xl border border-slate-800 bg-slate-900/60 p-4 ${className}`}>
      {(title || right) && (
        <header className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-400">{title}</h2>
          {right}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, tone = "text-white" }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="text-xs uppercase tracking-wide text-slate-400">{label}</div>
      <div className={`mt-1 text-3xl font-bold ${tone}`}>{value}</div>
    </div>
  );
}

export function ErrorNote({ error }) {
  if (!error) return null;
  return (
    <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
      {error.message}. Is the LOG NEXUS server running on port 8000?
    </div>
  );
}

export function Empty({ children }) {
  return <div className="py-8 text-center text-sm text-slate-500">{children}</div>;
}

/** Horizontal bar list: items = [{name, count}] */
export function BarList({ items, color = "bg-nexus-500" }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (!items.length) return <Empty>No data yet</Empty>;
  return (
    <ul className="space-y-2">
      {items.map((i) => (
        <li key={i.name} className="text-sm">
          <div className="mb-0.5 flex justify-between">
            <span className="truncate pr-2">{i.name ?? "—"}</span>
            <span className="tabular-nums text-slate-400">{i.count.toLocaleString()}</span>
          </div>
          <div className="h-1.5 rounded bg-slate-800">
            <div className={`h-1.5 rounded ${color}`} style={{ width: `${(i.count / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}
